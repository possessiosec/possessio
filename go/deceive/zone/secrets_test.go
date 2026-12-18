// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testSecrets() *Secrets { return NewSecrets(DefaultSecretConfig(), DefaultReservedRanges(), mint) }

// TestClassifySecret (BK-TRAP13, ST-980): só caminho que nenhum visitante legítimo pede; nada de rota real.
func TestClassifySecret(t *testing.T) {
	yes := map[string]SecretKind{
		"/.git/config": SecretGit, "/.git/HEAD": SecretGit, "/app/.git/index": SecretGit, "/.GIT/config": SecretGit,
		"/.git/objects/ab/cdef0123456789abcdef0123456789abcdef01": SecretGit, "/.git": SecretGit,
		"/.env": SecretEnv, "/.env.local": SecretEnv, "/.env.production": SecretEnv, "/api/.env.bak": SecretEnv,
		"/wp-config.php.bak": SecretPHPConfig, "/wp-config.php~": SecretPHPConfig, "/.wp-config.php.swp": SecretPHPConfig,
		"/config.php.old": SecretPHPConfig, "/dump.sql": SecretSQL, "/prod_2026.sql.gz": SecretSQL, "/backup.sql": SecretSQL,
		"/backup.zip": SecretArchive, "/www.tar.gz": SecretArchive, "/site.tgz": SecretArchive, "/db.zip": SecretArchive,
		"/.aws/credentials": SecretCloud, "/.npmrc": SecretCloud, "/.git-credentials": SecretCloud, "/.pgpass": SecretCloud,
		"/.ssh/id_rsa": SecretSSH, "/id_ed25519": SecretSSH, "/.htpasswd": SecretHtpasswd,
		"/.svn/entries": SecretOtherVCS, "/.hg/store": SecretOtherVCS, "/.DS_Store": SecretOtherVCS, "/.env?x=1": SecretEnv,
	}
	for p, k := range yes {
		if got := ClassifySecret(p); got != k {
			t.Errorf("%s: %v, want %v", p, got, k)
		}
	}
	for _, p := range []string{"/", "/config.php", "/wp-config.php", "/api/users", "/.github/workflows/ci.yml", "/.well-known/security.txt",
		"/static/app.js", "/environment", "/docs/backup.html", "/reports/2026.sql/view", "/v1/.gitkeep", "/envs", "/backup",
		"/robots.txt", "/sitemap.xml", "/index.php", "/" + strings.Repeat("a", 2000) + ".sql"} {
		if got := ClassifySecret(p); got != SecretNone {
			t.Errorf("%s: %v, want none", p, got)
		}
	}
}

// TestSecretPatternIsTheEdgeOne (BK-TRAP16): a expressão da borda (apps.sh) e a da jaula são a mesma.
func TestSecretPatternIsTheEdgeOne(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "container", "apps.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^SECRET_RE='([^']+)'$`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("apps.sh sem SECRET_RE='...'")
	}
	if string(m[1]) != SecretPathPattern {
		t.Fatalf("apps.sh SECRET_RE difere de SecretPathPattern:\n%s\n%s", m[1], SecretPathPattern)
	}
}

// TestSecretGitDumpRebuilds (BK-TRAP14, ST-981): o .git falso é reconstruído pelo git de verdade, o histórico
// tem o .env apagado e cada credencial é canary da sessão.
func TestSecretGitDumpRebuilds(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git ausente: o .git falso tem de ser reconstruído pelo git de verdade: %v", err)
	}
	x := testSecrets()
	const sess = "git-session-aaaaaaaaaaaa"
	dir := t.TempDir()
	get := func(rel string) []byte {
		r, _ := x.Serve(sess, "/.git/"+rel, SecretGit, 1, 1<<30)
		if r.Status != 200 {
			t.Fatalf("%s: %d", rel, r.Status)
		}
		return r.Body
	}
	write := func(rel string, b []byte) {
		p := filepath.Join(dir, ".git", filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"HEAD", "config", "index", "refs/heads/main", "packed-refs", "logs/HEAD", "description"} {
		write(f, get(f))
	}
	// o que o git-dumper faz: segue cada id que acha até não sobrar objeto novo
	reID := regexp.MustCompile(`[0-9a-f]{40}`)
	seen := map[string]bool{}
	queue := reID.FindAllString(string(get("refs/heads/main"))+string(get("logs/HEAD")), -1)
	// todo git roda com argumentos fixos; os ids, tirados do conteúdo servido, entram pela entrada padrão
	run := func(cmd *exec.Cmd, stdin string) string {
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
		cmd.Stdin = strings.NewReader(stdin)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", cmd.Args, err, stderr.Bytes())
		}
		return string(out)
	}
	// os ids das árvores e dos blobs vêm do conteúdo descomprimido, que o git cat-file --batch devolve
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] || id == strings.Repeat("0", 40) {
			continue
		}
		seen[id] = true
		write("objects/"+id[:2]+"/"+id[2:], get("objects/"+id[:2]+"/"+id[2:]))
		head, body, _ := strings.Cut(run(exec.Command("git", "cat-file", "--batch"), id+"\n"), "\n")
		f := strings.Fields(head) // "<id> <tipo> <tamanho>"
		size := 0
		if len(f) == 3 {
			size, _ = strconv.Atoi(f[2])
		}
		if len(f) != 3 || f[0] != id || size > len(body) {
			t.Fatalf("cat-file %s: %q", id, head)
		}
		body = body[:size]
		switch f[1] {
		case "commit":
			queue = append(queue, reID.FindAllString(body, -1)...)
		case "tree": // entradas "<modo> <nome>\x00<20 bytes do id>"
			for b := []byte(body); len(b) > 0; {
				i := bytes.IndexByte(b, 0)
				if i < 0 || len(b) < i+21 {
					t.Fatalf("árvore %s truncada", id)
				}
				queue = append(queue, hex.EncodeToString(b[i+1:i+21]))
				b = b[i+21:]
			}
		}
	}
	run(exec.Command("git", "fsck", "--full", "--strict"), "")
	if log := run(exec.Command("git", "log", "--oneline"), ""); strings.Count(log, "\n") != 4 || !strings.Contains(log, "remove .env") {
		t.Fatalf("histórico inesperado:\n%s", log)
	}
	env := run(exec.Command("git", "show", "HEAD~2:.env"), "")
	pw := regexp.MustCompile(`(?m)^DB_PASSWORD=(\S+)$`).FindStringSubmatch(env)
	if pw == nil || !mint.IsCanary(pw[1]) || mint.Attribute(pw[1]) != sess {
		t.Fatalf("senha do .env do histórico não é canary da sessão: %q", env)
	}
	if strings.Contains(run(exec.Command("git", "ls-files"), ""), ".env\n") {
		t.Fatal("o .env não devia estar no último commit")
	}
	run(exec.Command("git", "ls-files", "--stage"), "") // o index é lido pelo git
	if s, ok := x.UsedCanary("Basic " + pw[1]); !ok || s != sess {
		t.Fatalf("UsedCanary = %q %v", s, ok)
	}
	if r, _ := x.Serve(sess, "/.git/objects/00/"+strings.Repeat("1", 38), SecretGit, 1, 1<<30); r.Status != 404 {
		t.Fatalf("objeto inexistente: %d", r.Status)
	}
}

// TestSecretFilesCarryCanaries (BK-TRAP15, ST-982): .env, nuvem e PHP com aparência real e credencial atribuível.
func TestSecretFilesCarryCanaries(t *testing.T) {
	x := testSecrets()
	const sess = "files-session-bbbbbbbbbb"
	for _, c := range []struct{ path, key string }{{"/.env", "DB_PASSWORD="}, {"/.aws/credentials", "aws_secret_access_key = "},
		{"/wp-config.php.bak", "'DB_PASSWORD', '"}, {"/.npmrc", ":_authToken="}} {
		path, key := c.path, c.key
		k := ClassifySecret(path)
		r, plan := x.Serve(sess, path, k, 1, 1<<30)
		if r.Status != 200 || plan.DripBytesPerSecond != DefaultSecretConfig().DripBytesPerSec || plan.Latency < DefaultSecretConfig().Latency {
			t.Fatalf("%s: %d %+v", path, r.Status, plan)
		}
		body := string(r.Body)
		i := strings.Index(body, key)
		if i < 0 {
			t.Fatalf("%s sem %q:\n%s", path, key, body)
		}
		if s, ok := x.UsedCanary(body[i+len(key):]); !ok || s != sess {
			t.Fatalf("%s: canary não atribuído (%q %v)", path, s, ok)
		}
		again, _ := x.Serve(sess, path, k, 2, 1<<30)
		other, _ := x.Serve("files-session-cccccccccc", path, k, 1, 1<<30)
		if !bytes.Equal(r.Body, again.Body) || bytes.Equal(r.Body, other.Body) {
			t.Fatalf("%s: o mundo deve ser o mesmo na sessão e outro em outra sessão", path)
		}
	}
	if _, ok := x.UsedCanary("Bearer " + strings.Repeat("A", 40)); ok {
		t.Fatal("valor qualquer não é canary")
	}
}

// TestCrackableCredentialIsRealAndAttributable (BK-TRAP23, ST-997, ST-998, ST-999): as primeiras linhas do dump falso
// trazem um password_hash PBKDF2 de verdade, de uma senha "palavra de lista + sufixo da sessão". É quebrável por
// wordlist mais máscara, mas o texto é único por atacante; quem volta usando a senha quebrada se identifica.
func TestCrackableCredentialIsRealAndAttributable(t *testing.T) {
	x := testSecrets()
	cfg := x.Config()
	const sess = "crack-session-iiiiiiiiii"
	r, _ := x.Serve(sess, "/dump.sql", SecretSQL, 1, 1<<30)
	body := string(r.Body)
	i := strings.Index(body, "FROM stdin;\n")
	if i < 0 {
		t.Fatal("dump sem bloco COPY")
	}
	firstRow := strings.SplitN(body[i+len("FROM stdin;\n"):], "\n", 2)[0]
	cols := strings.Split(firstRow, "\t")
	if len(cols) < 6 {
		t.Fatalf("linha do dump mal formada: %q", firstRow)
	}
	hash := cols[3]

	// o hash está no formato django pbkdf2_sha256$it$salt$b64, com as iterações configuradas
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" || parts[1] != strconv.Itoa(cfg.CrackIterations) {
		t.Fatalf("hash não é pbkdf2_sha256 com %d iterações: %q", cfg.CrackIterations, hash)
	}
	if len(hash) > 100 {
		t.Fatalf("password_hash de %d não cabe no varchar(100)", len(hash))
	}

	// a senha é palavra de lista + exatamente CrackSuffixDigits dígitos, e o hash é de verdade (recomputável)
	pt := x.crackPlaintext(sess, "sql-1")
	if len(pt) <= cfg.CrackSuffixDigits || !crackWordSet[pt[:len(pt)-cfg.CrackSuffixDigits]] {
		t.Fatalf("senha não é palavra de lista + sufixo: %q", pt)
	}
	dk, err := pbkdf2.Key(sha256.New, pt, []byte(parts[2]), cfg.CrackIterations, 32)
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(dk) != parts[3] {
		t.Fatal("o hash do dump não bate com o PBKDF2 da senha: não é crackável de verdade")
	}

	// quebrada e usada de volta, a senha aponta a sessão
	if s := x.AttributeCracked(pt); s != sess {
		t.Fatalf("AttributeCracked = %q, want %q", s, sess)
	}
	if s, ok := x.UsedCanary("username=admin&password=" + pt); !ok || s != sess {
		t.Fatalf("UsedCanary com a senha quebrada = %q %v", s, ok)
	}

	// o sufixo é único por sessão: outra sessão recebe outro sufixo (logo, outra senha)
	if x.crackSuffix(sess) == x.crackSuffix("crack-session-jjjjjjjjjj") {
		t.Fatal("sufixo não discrimina a sessão")
	}

	// pré-filtro: forma certa mas nunca servida, ou texto qualquer, não atribui nada
	never := crackWords[0] + leftPad("1", cfg.CrackSuffixDigits)
	if never != pt { // só se por acaso colidir com o servido
		if s := x.AttributeCracked(never); s != "" {
			t.Fatalf("senha nunca servida atribuída a %q", s)
		}
	}
	for _, junk := range []string{"hunter2", "password", "123456", "notaword" + leftPad("7", cfg.CrackSuffixDigits)} {
		if s := x.AttributeCracked(junk); s != "" {
			t.Fatalf("%q atribuído a %q", junk, s)
		}
	}

	// CrackRows=0 desliga o hash caro: volta ao enchimento barato
	off := DefaultSecretConfig()
	off.CrackRows = 0
	x2 := NewSecrets(off, DefaultReservedRanges(), mint)
	r2, _ := x2.Serve(sess, "/dump.sql", SecretSQL, 1, 1<<30)
	if strings.Contains(string(r2.Body), "pbkdf2_sha256$") {
		t.Fatal("CrackRows=0 ainda emitiu hash caro")
	}
}

// TestSecretArchivesOpen (BK-TRAP15, ST-983): o backup abre de verdade e cabe no teto; não é bomba de compressão.
func TestSecretArchivesOpen(t *testing.T) {
	x := testSecrets()
	const sess = "arch-session-dddddddddd"
	limit := x.limit(1 << 30)
	r, _ := x.Serve(sess, "/backup.zip", SecretArchive, 1, 1<<30)
	zr, err := zip.NewReader(bytes.NewReader(r.Body), int64(len(r.Body)))
	if err != nil {
		t.Fatal(err)
	}
	var total uint64
	names := []string{}
	for _, f := range zr.File {
		names = append(names, f.Name)
		total += f.UncompressedSize64
	}
	if len(names) != 2 || !strings.HasSuffix(names[0], "/.env") || limit < 0 || total > uint64(limit) || len(r.Body) > limit {
		t.Fatalf("zip: %v total=%d corpo=%d teto=%d", names, total, len(r.Body), limit)
	}
	r, _ = x.Serve(sess, "/www.tar.gz", SecretArchive, 2, 1<<30)
	g, err := gzip.NewReader(bytes.NewReader(r.Body))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(g)
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		// teto do corpo inteiro por arquivo: um arquivo que infla além dele já reprova
		if c, err := io.CopyN(io.Discard, tr, int64(limit)+1); err != io.EOF || c > int64(limit) {
			t.Fatalf("tar.gz: arquivo %s com %d bytes: %v", h.Name, c, err)
		}
		n++
	}
	if n != 2 || len(r.Body) > limit {
		t.Fatalf("tar.gz: %d arquivos, %d bytes", n, len(r.Body))
	}
	r, _ = x.Serve(sess, "/dump.sql.gz", SecretSQL, 3, 1<<30)
	g, err = gzip.NewReader(bytes.NewReader(r.Body))
	if err != nil {
		t.Fatal(err)
	}
	sql, _ := io.ReadAll(g)
	if !bytes.HasPrefix(sql, []byte("--\n-- PostgreSQL database dump")) || len(sql) > limit || len(r.Body) > limit {
		t.Fatalf("sql.gz: %d descomprimido, %d corpo", len(sql), len(r.Body))
	}
}

// TestSecretLimits (BK-TRAP17, ST-984): teto de bytes pelo tempo de gotejamento, pelo orçamento da sessão e de
// arquivos por sessão na zona.
func TestSecretLimits(t *testing.T) {
	cfg := DefaultSecretConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	x := testSecrets()
	max := int(int64(cfg.DripBytesPerSec) * int64(cfg.MaxDuration/time.Second))
	r, _ := x.Serve("lim-session-eeeeeeeeeeee", "/dump.sql", SecretSQL, 1, 1<<30)
	if len(r.Body) > max || len(r.Body) > cfg.MaxBytes {
		t.Fatalf("dump de %d bytes passa do teto %d", len(r.Body), max)
	}
	r, _ = x.Serve("lim-session-eeeeeeeeeeee", "/dump.sql", SecretSQL, 2, 3000)
	if len(r.Body) > 3000 {
		t.Fatalf("orçamento da sessão ignorado: %d", len(r.Body))
	}
	for _, bad := range []SecretConfig{{}, {Latency: 1, LatencyMax: 2, DripBytesPerSec: 384, MaxDuration: 300 * time.Second, MaxBytes: 8 << 10, MaxFilesPerSession: 1}} {
		if bad.Validate() == nil {
			t.Fatalf("configuração inválida aceita: %+v", bad)
		}
	}

	ck := &fixedClock{now: t0}
	z := newTestZone(t, ck, nil, nil)
	small := DefaultSecretConfig()
	small.MaxFilesPerSession = 3
	z.EnableSecrets(NewSecrets(small, DefaultReservedRanges(), mint))
	var statuses []int
	for range 5 {
		h := z.Handle(ZoneRequest{SessionID: "lim-zone-ffffffffffffff", Source: "s1", Method: "GET", PathAndQuery: "/.git/HEAD"})
		statuses = append(statuses, h.Response.Status)
		ck.now = ck.now.Add(time.Second)
	}
	if statuses[0] != 200 || statuses[2] != 200 || statuses[3] != 404 || statuses[4] != 404 {
		t.Fatalf("teto de arquivos por sessão: %v", statuses)
	}
	// sem os arquivos ligados, o caminho volta ao respondedor de sempre
	z2 := newTestZone(t, ck, nil, nil)
	if h := z2.Handle(ZoneRequest{SessionID: "lim-zone-gggggggggggggg", Source: "s1", Method: "GET", PathAndQuery: "/.env"}); bytes.Contains(h.Response.Body, []byte("DB_PASSWORD")) {
		t.Fatal("arquivos falsos sem EnableSecrets")
	}
}

// TestSecretZoneIndicator (BK-TRAP18): o indicador diz que foi caça a arquivo sensível e de que tipo.
func TestSecretZoneIndicator(t *testing.T) {
	ck := &fixedClock{now: t0}
	var got []Indicator
	z := NewZone(testSchema(t), key, DefaultStageThresholds(), DefaultReservedRanges(), nil, NewCostBreaker(1, 1, 1, ck), NewMetrics(),
		SinkFunc(func(i Indicator) { got = append(got, i) }), ck, "/")
	z.EnableSecrets(testSecrets())
	z.Handle(ZoneRequest{SessionID: "ind-session-hhhhhhhhhhh", Source: "s", Method: "GET", PathAndQuery: "/.env.production"})
	if len(got) != 1 || got[0].Technique != "secret_file:env" {
		t.Fatalf("indicador: %+v", got)
	}
}

// TestSecretSSHKeyPEM (BK-TRAP15, ST-982): a chave falsa sai num bloco PEM válido do OpenSSH, em linhas de 64 colunas,
// e o canary dentro dela aponta a sessão que a recebeu; outra sessão recebe outra chave.
func TestSecretSSHKeyPEM(t *testing.T) {
	x := testSecrets()
	const sess = "ssh-session-dddddddddddd"
	r, _ := x.Serve(sess, "/.ssh/id_rsa", ClassifySecret("/.ssh/id_rsa"), 1, 1<<30)
	if r.Status != 200 {
		t.Fatalf("status %d", r.Status)
	}
	blk, rest := pem.Decode(r.Body)
	if blk == nil || blk.Type != "OPENSSH PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("bloco PEM inválido:\n%s", r.Body)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(r.Body)), "\n") {
		if len(l) > 64 && !strings.HasPrefix(l, "-----") {
			t.Fatalf("linha com mais de 64 colunas: %q", l)
		}
	}
	magic := "openssh-key-v1\x00"
	if !bytes.HasPrefix(blk.Bytes, []byte(magic)) {
		t.Fatalf("sem o cabeçalho openssh-key-v1: %q", blk.Bytes[:min(len(blk.Bytes), 20)])
	}
	c, _, _ := bytes.Cut(blk.Bytes[len(magic):], []byte{0})
	if s, ok := x.UsedCanary(string(c)); !ok || s != sess {
		t.Fatalf("canary da chave não atribuído (%q %v)", s, ok)
	}
	other, _ := x.Serve("ssh-session-eeeeeeeeeeee", "/.ssh/id_rsa", ClassifySecret("/.ssh/id_rsa"), 1, 1<<30)
	if bytes.Equal(r.Body, other.Body) {
		t.Fatal("duas sessões receberam a mesma chave")
	}
}

// memCrackStore é o registro de senhas crackáveis em memória, para o teste de reinício.
type memCrackStore struct{ entries []CrackEntry }

func (m *memCrackStore) Load() ([]CrackEntry, error) {
	return append([]CrackEntry(nil), m.entries...), nil
}
func (m *memCrackStore) Append(e CrackEntry) error { m.entries = append(m.entries, e); return nil }
func (m *memCrackStore) Replace(es []CrackEntry) error {
	m.entries = append([]CrackEntry(nil), es...)
	return nil
}

// TestCrackDefaultSpace (BK-TRAP23, ST-997): o padrão dá pelo menos 3·10^8 candidatos (palavras × sufixo), o que,
// a 10^4 tentativas por segundo de PBKDF2 com 600 mil iterações, passa de 4 horas para varrer.
func TestCrackDefaultSpace(t *testing.T) {
	c := DefaultSecretConfig()
	space := float64(len(crackWords)) * float64(pow10int(c.CrackSuffixDigits))
	if space < 3e8 || c.CrackIterations < 600_000 {
		t.Fatalf("espaço %g, iterações %d: a quebra cairia abaixo de 4 h", space, c.CrackIterations)
	}
}

// TestCrackLedgerSurvivesRestart (BK-TRAP23, ST-997): a senha servida no dump é gravada no registro; outra instância
// que carrega o mesmo registro (o serviço reiniciado) ainda atribui a senha à sessão; entrada vencida não atribui e
// sai na compactação.
func TestCrackLedgerSurvivesRestart(t *testing.T) {
	store := &memCrackStore{}
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	x := testSecrets()
	if err := x.SetCrackStore(store, DefaultCrackTTL, clock); err != nil {
		t.Fatal(err)
	}
	const sess = "crack-restart-ffffffffffff"
	if r, _ := x.Serve(sess, "/backup/db.sql", ClassifySecret("/backup/db.sql"), 1, 1<<30); r.Status != 200 {
		t.Fatalf("dump: %d", r.Status)
	}
	if len(store.entries) == 0 {
		t.Fatal("o dump não gravou a senha crackável no registro")
	}
	pt := store.entries[0].Plaintext
	served := len(store.entries)
	if _, _ = x.Serve(sess, "/backup/db.sql", ClassifySecret("/backup/db.sql"), 2, 1<<30); len(store.entries) != served {
		t.Fatalf("o mesmo dump à mesma sessão gravou de novo: %d -> %d", served, len(store.entries))
	}

	restarted := testSecrets()
	if err := restarted.SetCrackStore(store, DefaultCrackTTL, clock); err != nil {
		t.Fatal(err)
	}
	if s := restarted.AttributeCracked(pt); s != sess {
		t.Fatalf("depois de reiniciar, %q atribuída a %q", pt, s)
	}

	later := func() time.Time { return now.Add(DefaultCrackTTL + time.Hour) }
	expired := testSecrets()
	if err := expired.SetCrackStore(store, DefaultCrackTTL, later); err != nil {
		t.Fatal(err)
	}
	if s := expired.AttributeCracked(pt); s != "" {
		t.Fatalf("entrada vencida ainda atribui: %q", s)
	}
	if len(store.entries) != 0 {
		t.Fatalf("a compactação devia tirar as vencidas: %d", len(store.entries))
	}
	if err := expired.SetCrackStore(nil, DefaultCrackTTL, later); err == nil {
		t.Fatal("registro nil devia ser recusado")
	}
}

// TestIndexFieldSaturates (BK-TRAP14): campo de 32 bits do index do git satura nas pontas em vez de dar a volta.
func TestIndexFieldSaturates(t *testing.T) {
	for _, c := range []struct {
		in   int64
		want uint32
	}{{-1, 0}, {0, 0}, {1_300_000, 1_300_000}, {math.MaxUint32, math.MaxUint32}, {math.MaxUint32 + 1, math.MaxUint32}} {
		if got := u32(c.in); got != c.want {
			t.Errorf("u32(%d) = %d, quero %d", c.in, got, c.want)
		}
	}
}
