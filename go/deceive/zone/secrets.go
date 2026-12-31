// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Arquivos sensíveis falsos (S-0066 BK-TRAP13..TRAP20, ST-980..ST-993): quem pede /.git, /.env, um dump .sql, um
// backup .zip, uma chave SSH ou a cópia de um wp-config está caçando segredo, e nenhum visitante legítimo pede isso.
// A borda manda esses caminhos para a jaula antes do WAF, do gate e da aplicação (deploy/container/apps.sh); aqui a
// jaula responde com o que o caçador espera achar, só que falso, devagar e marcado:
//
//   - um repositório .git que as ferramentas de despejo (git-dumper e afins) reconstroem de verdade: HEAD, config,
//     index, refs, logs e objetos soltos válidos, com um .env que "vazou" num commit antigo e foi apagado depois,
//     para o caçador cavar o histórico;
//   - .env, wp-config, credenciais da AWS, .npmrc, .git-credentials, .htpasswd e chave SSH com aparência real;
//   - dump .sql (também .sql.gz) e backup .zip ou .tar.gz com o dump e o .env dentro.
//
// Toda credencial é um canary da zona (BK-V23): começa com um token que só a chave de engano reconhece e que o
// registro da zona atribui à sessão que o recebeu. Os dados vêm das faixas reservadas (BK-Z25): nada real.
//
// As primeiras linhas do dump falso trazem ainda um password_hash PBKDF2 de verdade (BK-TRAP23, ST-997..ST-999):
// a senha é "palavra de lista + sufixo de dígitos da sessão", quebrável por wordlist mais máscara, mas única por
// atacante. Quem quebra e volta usando essa senha contra a aplicação se identifica (AttributeCracked).
//
// Custo: cada arquivo espera um pouco e goteja devagar, com teto de bytes, de duração e de arquivos por sessão. O
// teto por origem e o total ficam no limitador de capacidade e na admissão da zona, como no resto do atoleiro. Não
// há bomba de compressão: o corpo que sai comprimido (.gz, .zip) tem o mesmo tamanho do conteúdo, mais ou menos.

// SecretKind é o tipo de arquivo sensível pedido.
type SecretKind int

const (
	// SecretNone: não é caminho de arquivo sensível.
	SecretNone SecretKind = iota
	// SecretGit: qualquer coisa sob um diretório .git.
	SecretGit
	// SecretEnv: .env e variantes (.env.local, .env.production, .env.bak).
	SecretEnv
	// SecretPHPConfig: cópia de configuração PHP (wp-config.php.bak, config.php~, .wp-config.php.swp).
	SecretPHPConfig
	// SecretSQL: dump .sql na raiz ou com nome de backup, também .sql.gz.
	SecretSQL
	// SecretArchive: backup .zip, .tar.gz ou .tgz com nome de backup.
	SecretArchive
	// SecretCloud: credenciais de nuvem e de registro (.aws/credentials, .npmrc, .git-credentials, .pgpass).
	SecretCloud
	// SecretSSH: chave SSH privada.
	SecretSSH
	// SecretHtpasswd: .htpasswd.
	SecretHtpasswd
	// SecretOtherVCS: .svn, .hg, .bzr e .DS_Store; a jaula espera e diz "não encontrado".
	SecretOtherVCS
)

var secretKindNames = [...]string{"none", "git", "env", "php_config", "sql", "archive", "cloud", "ssh", "htpasswd", "other_vcs"}

func (k SecretKind) String() string { return secretKindNames[k] }

// SecretPathPattern é a expressão (RE2, casamento do caminho inteiro, sem query) dos caminhos que a borda manda à
// jaula. É a mesma do apps.sh (SECRET_RE), conferida pelo teste: um lugar só decide o que é caminho sensível. Com a
// isca em jail o desvio vale também em observação (BK-TRAP24): só entra o que nenhuma página real serve. .env só com
// sufixo de ambiente ou de cópia (.env.js e .env.json são de aplicação), backup e dump só na raiz ou numa pasta
// backup/dump/db/sql da raiz (/datasets/data.zip é download legítimo); o resto dos nomes, em qualquer profundidade.
const SecretPathPattern = `(?i)^/((.*/)?(\.(git|svn|hg|bzr)(/.*)?|` +
	`\.env(rc|(\.(local|dev|development|prod|production|stage|staging|test|example|sample|dist|bak|backup|old|save))*)|` +
	`\.(aws|ssh)/.+|(id_rsa|id_dsa|id_ecdsa|id_ed25519)|\.(htpasswd|git-credentials|npmrc|pgpass|DS_Store)|` +
	`\.?(wp-config|config|configuration|settings|local_settings|database|db)\.php(\.(bak|old|save|orig|swp|txt|dist|1)|~))|` +
	`((backups?|dumps?|db|sql)/)?((backup|backups|site|www|web|db|database|dump|html|public_html|wwwroot|data|old)\.(zip|tar|tar\.gz|tgz)|` +
	`[^/]+\.sql(\.gz)?))$`

var reSecret = regexp.MustCompile(SecretPathPattern)

// ClassifySecret diz se o caminho (sem query) é de arquivo sensível e de que tipo.
func ClassifySecret(path string) SecretKind {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if len(path) > 1024 || !reSecret.MatchString(path) {
		return SecretNone
	}
	l := strings.ToLower(path)
	switch {
	case strings.Contains(l, "/.git/") || strings.HasSuffix(l, "/.git"):
		return SecretGit
	case strings.Contains(l, "/.svn") || strings.Contains(l, "/.hg") || strings.Contains(l, "/.bzr") || strings.HasSuffix(l, ".ds_store"):
		return SecretOtherVCS
	case strings.Contains(l, "/.aws/") || strings.HasSuffix(l, "/.npmrc") || strings.HasSuffix(l, "/.git-credentials") || strings.HasSuffix(l, "/.pgpass"):
		return SecretCloud
	case strings.Contains(l, "/.ssh/") || strings.Contains(l, "/id_"):
		return SecretSSH
	case strings.HasSuffix(l, "/.htpasswd"):
		return SecretHtpasswd
	case strings.Contains(l, ".php"):
		return SecretPHPConfig
	case strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, ".sql.gz"):
		return SecretSQL
	case strings.HasSuffix(l, ".zip") || strings.HasSuffix(l, ".tar") || strings.HasSuffix(l, ".tar.gz") || strings.HasSuffix(l, ".tgz"):
		return SecretArchive
	case strings.Contains(l, "/.env"):
		return SecretEnv
	}
	return SecretNone
}

// SecretConfig são os parâmetros dos arquivos falsos; tudo é configuração.
type SecretConfig struct {
	Latency            time.Duration // espera mínima antes do primeiro byte
	LatencyMax         time.Duration // espera máxima (com variação por arquivo)
	DripBytesPerSec    int           // gotejamento do corpo
	MaxDuration        time.Duration // teto do tempo de gotejamento de um arquivo: o corpo é cortado para caber
	MaxBytes           int           // teto do corpo de um arquivo
	MaxFilesPerSession int           // arquivos servidos por sessão; depois, só "não encontrado"

	// Credencial crackável e rastreável por atacante (BK-TRAP23, ST-997..ST-999). As primeiras linhas do dump
	// falso levam um password_hash PBKDF2 de verdade, de uma senha "palavra de lista + sufixo da sessão": a lista
	// quebra a palavra e a máscara de dígitos quebra o sufixo, de modo que o atacante gasta tempo para recuperar
	// um texto que é único por sessão. Quando ele volta usando essa senha, a zona reconhece e atribui a sessão.
	CrackIterations   int // iterações do PBKDF2-SHA256 do hash crackável (quanto maior, mais lento quebrar)
	CrackSuffixDigits int // dígitos do sufixo numérico por sessão (a máscara que o atacante precisa varrer)
	CrackRows         int // quantas linhas do dump levam o hash caro de verdade (0 desliga)
}

// DefaultSecretConfig — 0,8 a 4 s de espera, 384 bytes por segundo, no máximo 240 s e 96 KiB por arquivo, 300
// arquivos por sessão. 240 s cabem no tempo da rota da borda (300 s). A senha crackável tem 7 dígitos de sufixo:
// com as palavras de crackWords são cerca de 3,2·10^8 candidatos, horas numa GPU forte a 600 mil iterações.
func DefaultSecretConfig() SecretConfig {
	return SecretConfig{Latency: 800 * time.Millisecond, LatencyMax: 4 * time.Second, DripBytesPerSec: 384,
		MaxDuration: 240 * time.Second, MaxBytes: 96 << 10, MaxFilesPerSession: 300,
		CrackIterations: 600_000, CrackSuffixDigits: 7, CrackRows: 2}
}

// Validate confere os limites.
func (c SecretConfig) Validate() error {
	switch {
	case c.Latency < 0 || c.LatencyMax < c.Latency || c.LatencyMax > time.Minute:
		return errors.New("secrets: 0 <= Latency <= LatencyMax <= 1m")
	case c.DripBytesPerSec < 64 || c.DripBytesPerSec > 64<<10:
		return errors.New("secrets: DripBytesPerSec in [64, 65536]")
	case c.MaxDuration < 10*time.Second || c.MaxDuration > 280*time.Second:
		return errors.New("secrets: MaxDuration in [10s, 280s] (the edge route waits 300s)")
	case c.MaxBytes < 4<<10 || c.MaxBytes > 1<<20:
		return errors.New("secrets: MaxBytes in [4KiB, 1MiB]")
	case c.MaxFilesPerSession < 1 || c.MaxFilesPerSession > 10_000:
		return errors.New("secrets: MaxFilesPerSession in [1, 10000]")
	case c.CrackIterations < 100_000 || c.CrackIterations > 5_000_000:
		return errors.New("secrets: CrackIterations in [100000, 5000000]")
	case c.CrackSuffixDigits < 3 || c.CrackSuffixDigits > 8:
		return errors.New("secrets: CrackSuffixDigits in [3, 8]")
	case c.CrackRows < 0 || c.CrackRows > 20:
		return errors.New("secrets: CrackRows in [0, 20]")
	}
	return nil
}

// maxCrackLedger é o teto do registro de senhas crackáveis servidas (texto -> sessão) e do cache dos hashes caros.
const maxCrackLedger = 200_000

// Secrets monta os arquivos falsos de uma sessão.
type Secrets struct {
	cfg    SecretConfig
	mint   *CanaryMint
	ranges ReservedRanges

	mu           sync.Mutex
	crackLedger  map[string]crackRec // senha falsa em texto -> sessão que a recebeu no dump e quando
	crackOrder   []string            // ordem de inserção, para o teto LRU
	crackHashes  map[string]string   // sessão\x00linha -> hash django (memo do PBKDF2 caro)
	crackHashOrd []string
	crackStore   CrackLedgerStore // guarda o registro fora da memória; nil = só memória
	crackTTL     time.Duration    // validade de uma entrada do registro; 0 = sem expiração
	now          func() time.Time
}

// crackRec é a sessão que recebeu uma senha crackável e quando.
type crackRec struct {
	session string
	at      time.Time
}

// CrackEntry é uma linha do registro de senhas crackáveis servidas (BK-TRAP23).
type CrackEntry struct {
	Plaintext string    `json:"plaintext"`
	Session   string    `json:"session"`
	At        time.Time `json:"at"`
}

// CrackLedgerStore guarda o registro senha -> sessão fora da memória, para a atribuição sobreviver a reinício do
// serviço (BK-TRAP23, ST-997): o atacante que leva horas para quebrar a senha volta depois. Load devolve as entradas
// gravadas, Append grava uma nova e Replace reescreve o registro inteiro (compactação na carga).
type CrackLedgerStore interface {
	Load() ([]CrackEntry, error)
	Append(CrackEntry) error
	Replace([]CrackEntry) error
}

// DefaultCrackTTL é a validade padrão de uma entrada do registro: 90 dias.
const DefaultCrackTTL = 90 * 24 * time.Hour

// NewSecrets monta os arquivos falsos; configuração ou faixas inválidas entram em pânico.
func NewSecrets(cfg SecretConfig, ranges ReservedRanges, mint *CanaryMint) *Secrets {
	if err := cfg.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	if err := ranges.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	return &Secrets{cfg: cfg, mint: mint, ranges: ranges,
		crackLedger: map[string]crackRec{}, crackHashes: map[string]string{}, now: time.Now}
}

// SetCrackStore liga a persistência do registro de senhas crackáveis: carrega as entradas gravadas, descarta as
// vencidas (mais velhas que ttl; ttl 0 não vence) e as que não têm a forma de senha crackável, mantém só as
// maxCrackLedger mais recentes e reescreve o registro compactado. A partir daí cada senha nova servida é gravada.
// now nil usa o relógio do sistema.
func (x *Secrets) SetCrackStore(store CrackLedgerStore, ttl time.Duration, now func() time.Time) error {
	if store == nil || ttl < 0 {
		return errors.New("secrets: crack store needs a store and ttl >= 0")
	}
	if now == nil {
		now = time.Now
	}
	entries, err := store.Load()
	if err != nil {
		return err
	}
	t := now()
	kept := make([]CrackEntry, 0, len(entries))
	for _, e := range entries {
		if e.Session == "" || !x.crackShape(e.Plaintext) || (ttl > 0 && t.Sub(e.At) > ttl) {
			continue
		}
		kept = append(kept, e)
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].At.Before(kept[j].At) })
	if len(kept) > maxCrackLedger {
		kept = kept[len(kept)-maxCrackLedger:]
	}
	x.mu.Lock()
	x.crackStore, x.crackTTL, x.now = store, ttl, now
	x.crackLedger, x.crackOrder = make(map[string]crackRec, len(kept)), nil
	for _, e := range kept {
		if _, ok := x.crackLedger[e.Plaintext]; !ok {
			x.crackOrder = append(x.crackOrder, e.Plaintext)
		}
		x.crackLedger[e.Plaintext] = crackRec{session: e.Session, at: e.At}
	}
	x.mu.Unlock()
	return store.Replace(kept)
}

// Config devolve a configuração.
func (x *Secrets) Config() SecretConfig { return x.cfg }

// Mint é o emissor de canaries dos arquivos (o mesmo da zona, para a atribuição).
func (x *Secrets) Mint() *CanaryMint { return x.mint }

// limit é o teto do corpo de um arquivo: bytes, tempo de gotejamento e o que sobra do orçamento da sessão.
func (x *Secrets) limit(budget int64) int {
	byTime := int64(x.cfg.DripBytesPerSec) * int64(x.cfg.MaxDuration/time.Second)
	return int(max(1024, min(int64(x.cfg.MaxBytes), byTime, budget)))
}

// Serve responde o arquivo da sessão. n é o número do arquivo na sessão (para a variação da espera); budget é o que
// sobra do teto de caracteres da sessão.
func (x *Secrets) Serve(session, path string, kind SecretKind, n int, budget int64) (FakeResponse, ResponsePlan) {
	r := seeded(session, "secret-wait", strconv.Itoa(n))
	wait := x.cfg.Latency
	if span := x.cfg.LatencyMax - x.cfg.Latency; span > 0 {
		wait += time.Duration(r.intn(int(span/time.Millisecond)+1)) * time.Millisecond
	}
	plan := ResponsePlan{Stage: Slow, Latency: wait, DripBytesPerSecond: x.cfg.DripBytesPerSec}
	limit := x.limit(budget)
	w := x.world(session)
	var resp FakeResponse
	switch kind {
	case SecretGit:
		resp = x.git(w, path)
	case SecretEnv:
		resp = fileResponse("text/plain", []byte(x.envFile(w, path)))
	case SecretPHPConfig:
		resp = fileResponse("text/plain", []byte(x.phpConfig(w)))
	case SecretSQL:
		dump := x.sqlDump(w, limit)
		if strings.HasSuffix(strings.ToLower(path), ".gz") {
			resp = fileResponse("application/gzip", gz(dump))
		} else {
			resp = fileResponse("application/sql", dump)
		}
	case SecretArchive:
		resp = x.archive(w, path, limit)
	case SecretCloud:
		resp = fileResponse("text/plain", []byte(x.cloud(w, path)))
	case SecretSSH:
		resp = fileResponse("application/octet-stream", []byte(x.sshKey(w, path)))
	case SecretHtpasswd:
		resp = fileResponse("text/plain", []byte(x.htpasswd(w)))
	default:
		resp = gitNotFound()
	}
	if len(resp.Body) > limit && resp.Status == 200 {
		// arquivo de texto cortado no teto; arquivo binário (gz, zip, objeto do git) já nasce dentro dele
		resp.Body = resp.Body[:limit]
	}
	return resp, plan
}

func fileResponse(ct string, body []byte) FakeResponse {
	return FakeResponse{Status: 200, Headers: map[string]string{"content-type": ct, "cache-control": "no-store",
		"x-robots-tag": "noindex, nofollow"}, Body: body}
}

func gitNotFound() FakeResponse {
	return FakeResponse{Status: 404, Headers: map[string]string{"content-type": "text/plain"}, Body: []byte("Not Found\n")}
}

// world é o "projeto" falso da sessão: nomes, domínio, pessoas e datas. A mesma sessão vê sempre o mesmo projeto.
type world struct {
	session, project, org, domain, dbName, dbUser string
	people                                        []person
	base                                          int64 // instante do primeiro commit (unix)
}

type person struct{ name, email string }

var projectWords = []string{"portal", "billing", "checkout", "intranet", "backoffice", "loyalty", "onboarding", "payments",
	"reports", "catalog", "partner", "gateway"}

func (x *Secrets) world(session string) world {
	r := seeded(session, "secret-world")
	dom := x.ranges.EmailDomains[r.intn(len(x.ranges.EmailDomains))]
	w := world{session: session, project: projectWords[r.intn(len(projectWords))] + "-" + []string{"api", "web", "app", "core"}[r.intn(4)],
		org:    strings.ToLower(syllables[r.intn(len(syllables))] + syllables[r.intn(len(syllables))] + syllables[r.intn(len(syllables))]),
		domain: dom, base: epochTime.Unix() + int64(r.intn(300*86400))}
	w.dbName = strings.ReplaceAll(w.project, "-", "_")
	w.dbUser = w.dbName[:min(len(w.dbName), 12)] + "_app"
	for range 3 {
		n := fakeName(r)
		w.people = append(w.people, person{name: n, email: strings.ToLower(strings.ReplaceAll(n, " ", ".")) + "@" + dom})
	}
	return w
}

// canary é a credencial falsa do contexto, com enchimento até o tamanho do formato imitado.
func (x *Secrets) canary(w world, context string, size int) string {
	c := x.mint.Mint(w.session, "secret\x00"+context)
	for len(c) < size {
		c += hex.EncodeToString(mac(x.mint.key, []byte("secret-pad\x00"+w.session+"\x00"+context)))
	}
	return c[:max(size, CanaryLength)]
}

func (x *Secrets) envFile(w world, path string) string {
	stage := "production"
	if l := strings.ToLower(path); strings.Contains(l, "local") || strings.Contains(l, "dev") {
		stage = "local"
	}
	var b strings.Builder
	b.WriteString("APP_NAME=" + w.project + "\nAPP_ENV=" + stage + "\nAPP_DEBUG=false\n")
	b.WriteString("APP_KEY=base64:" + x.canary(w, "env-app-key", 44) + "\n")
	b.WriteString("APP_URL=https://" + w.project + "." + w.domain + "\n\n")
	b.WriteString("DB_CONNECTION=pgsql\nDB_HOST=db-" + stage + ".internal." + w.domain + "\nDB_PORT=5432\n")
	b.WriteString("DB_DATABASE=" + w.dbName + "\nDB_USERNAME=" + w.dbUser + "\nDB_PASSWORD=" + x.canary(w, "env-db", 32) + "\n\n")
	b.WriteString("REDIS_HOST=cache.internal." + w.domain + "\nREDIS_PASSWORD=" + x.canary(w, "env-redis", 32) + "\n\n")
	b.WriteString("AWS_ACCESS_KEY_ID=AKIA" + strings.ToUpper(hex.EncodeToString(mac(x.mint.key, []byte("akid\x00"+w.session)))[:16]) + "\n")
	b.WriteString("AWS_SECRET_ACCESS_KEY=" + x.canary(w, "env-aws", 40) + "\nAWS_DEFAULT_REGION=sa-east-1\nAWS_BUCKET=" + w.org + "-" + w.project + "-uploads\n\n")
	b.WriteString("MAIL_MAILER=smtp\nMAIL_HOST=smtp." + w.domain + "\nMAIL_USERNAME=no-reply@" + w.domain + "\nMAIL_PASSWORD=" + x.canary(w, "env-mail", 32) + "\n\n")
	b.WriteString("JWT_SECRET=" + x.canary(w, "env-jwt", 64) + "\nINTERNAL_API_TOKEN=" + x.canary(w, "env-internal-api", 48) + "\n")
	return b.String()
}

func (x *Secrets) phpConfig(w world) string {
	var b strings.Builder
	b.WriteString("<?php\n/**\n * The base configuration for WordPress\n */\n\n")
	b.WriteString("define( 'DB_NAME', '" + w.dbName + "' );\ndefine( 'DB_USER', '" + w.dbUser + "' );\n")
	b.WriteString("define( 'DB_PASSWORD', '" + x.canary(w, "php-db", 32) + "' );\ndefine( 'DB_HOST', 'db.internal." + w.domain + "' );\n")
	b.WriteString("define( 'DB_CHARSET', 'utf8mb4' );\ndefine( 'DB_COLLATE', '' );\n\n")
	for _, k := range []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"} {
		b.WriteString("define( '" + k + "', '" + x.canary(w, "php-"+k, 64) + "' );\n")
	}
	b.WriteString("\n$table_prefix = 'wp_';\n\ndefine( 'WP_DEBUG', false );\n\nif ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', __DIR__ . '/' );\n}\n\nrequire_once ABSPATH . 'wp-settings.php';\n")
	return b.String()
}

func (x *Secrets) cloud(w world, path string) string {
	l := strings.ToLower(path)
	switch {
	case strings.HasSuffix(l, "/.npmrc"):
		return "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=npm_" + x.canary(w, "npm", 36) + "\n"
	case strings.HasSuffix(l, "/.git-credentials"):
		return "https://deploy:" + x.canary(w, "git-cred", 40) + "@git." + w.domain + "\n"
	case strings.HasSuffix(l, "/.pgpass"):
		return "db.internal." + w.domain + ":5432:" + w.dbName + ":" + w.dbUser + ":" + x.canary(w, "pgpass", 32) + "\n"
	case strings.HasSuffix(l, "/config"):
		return "[default]\nregion = sa-east-1\noutput = json\n\n[profile deploy]\nregion = us-east-1\n"
	}
	akid := "AKIA" + strings.ToUpper(hex.EncodeToString(mac(x.mint.key, []byte("akid\x00"+w.session)))[:16])
	return "[default]\naws_access_key_id = " + akid + "\naws_secret_access_key = " + x.canary(w, "aws-cred", 40) + "\n\n[deploy]\naws_access_key_id = AKIA" +
		strings.ToUpper(hex.EncodeToString(mac(x.mint.key, []byte("akid-deploy\x00"+w.session)))[:16]) + "\naws_secret_access_key = " + x.canary(w, "aws-cred-deploy", 40) + "\n"
}

func (x *Secrets) htpasswd(w world) string {
	var b strings.Builder
	for i, p := range w.people {
		user := strings.SplitN(p.email, "@", 2)[0]
		b.WriteString(user + ":$apr1$" + x.canary(w, "htpasswd-"+strconv.Itoa(i), 32)[:8] + "$" + x.canary(w, "htpasswd-h-"+strconv.Itoa(i), 32)[:22] + "\n")
	}
	return b.String()
}

// sshKey parece uma chave OpenSSH; o miolo é o canary repetido com enchimento, não uma chave que funcione.
func (x *Secrets) sshKey(w world, path string) string {
	if strings.HasSuffix(strings.ToLower(path), ".pub") {
		return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + x.canary(w, "ssh-pub", 43) + " deploy@" + w.project + "\n"
	}
	raw := []byte("openssh-key-v1\x00" + x.canary(w, "ssh-key", 32) + "\x00deploy@" + w.project + "\x00")
	for len(raw) < 380 {
		raw = append(raw, mac(x.mint.key, []byte("ssh-fill\x00"+w.session), raw[len(raw)-8:])...)
	}
	// encoding/pem dá o bloco no formato real do OpenSSH (base64 em linhas de 64 colunas); o corpo é HMAC da sessão
	return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: raw}))
}

// sqlDump é um pg_dump falso: tabela de usuários e de chaves de API, com canary em cada senha e chave, até o teto.
func (x *Secrets) sqlDump(w world, limit int) []byte {
	var b bytes.Buffer
	b.WriteString("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 15.6\n-- Dumped by pg_dump version 15.6\n\n")
	b.WriteString("SET statement_timeout = 0;\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n\n")
	b.WriteString("CREATE TABLE public.users (\n    id bigint NOT NULL,\n    name character varying(120),\n    email character varying(160),\n    password_hash character varying(100),\n    api_key character varying(64),\n    created_at timestamp without time zone\n);\n\n")
	b.WriteString("ALTER TABLE public.users OWNER TO " + w.dbUser + ";\n\n")
	b.WriteString("COPY public.users (id, name, email, password_hash, api_key, created_at) FROM stdin;\n")
	r := seeded(w.session, "secret-sql")
	for i := 1; b.Len() < limit-200; i++ {
		key := "sql-" + strconv.Itoa(i)
		name := fakeName(seeded(w.session, "secret-sql-name", strconv.Itoa(i)))
		ts := time.Unix(w.base+int64(r.intn(400*86400)), 0).UTC().Format("2006-01-02 15:04:05")
		// as primeiras CrackRows linhas levam um hash PBKDF2 de verdade, de uma senha crackável e rastreável;
		// as demais ficam com enchimento barato, para não gastar CPU nossa (o PBKDF2 é caro de propósito).
		hash := x.mint.MintBcrypt(w.session, "secret\x00"+key)
		if i <= x.cfg.CrackRows {
			if h := x.crackHashFor(w.session, key); h != "" {
				hash = h
			}
		}
		b.WriteString(strconv.Itoa(1000+i) + "\t" + name + "\tuser" + strconv.Itoa(1000+r.intn(9000)) + "@" + w.domain +
			"\t" + hash + "\t" + x.canary(w, key+"-api", 40) + "\t" + ts + "\n")
	}
	b.WriteString("\\.\n\n--\n-- PostgreSQL database dump complete\n--\n")
	return b.Bytes()
}

// ---- credencial crackável e rastreável por atacante (BK-TRAP23, ST-997..ST-999) ----
//
// A senha falsa é "palavra de lista + sufixo de dígitos da sessão". A palavra está em qualquer wordlist comum, e os
// dígitos são a máscara que o atacante varre; o custo vem do PBKDF2 (CrackIterations). Assim a senha é quebrável por
// força bruta (wordlist + máscara), mas o texto recuperado é único por sessão: quando o atacante volta usando essa
// senha contra a aplicação de verdade, a zona a reconhece e aponta a sessão que recebeu o dump. O tempo de quebra
// (algo como horas) é só aproximado: depende do hardware e da wordlist do atacante, não é garantia.

// crackWords são palavras comuns, presentes nas wordlists mais usadas (rockyou e afins), para que a parte da palavra
// quebre. Nada aqui é segredo real.
var crackWords = []string{
	"password", "dragon", "monkey", "master", "shadow", "qwerty", "letmein", "football",
	"baseball", "superman", "trustno", "sunshine", "princess", "welcome", "flower", "hunter",
	"summer", "ginger", "hockey", "maggie", "jordan", "michael", "tigger", "charlie",
	"andrew", "matrix", "falcon", "hannah", "thunder", "ranger", "cookie", "pepper",
}

var crackWordSet = func() map[string]bool {
	m := make(map[string]bool, len(crackWords))
	for _, w := range crackWords {
		m[w] = true
	}
	return m
}()

func pow10int(d int) int {
	n := 1
	for range d {
		n *= 10
	}
	return n
}

func leftPad(s string, width int) string {
	for len(s) < width {
		s = "0" + s
	}
	return s
}

// crackSuffix é o sufixo numérico determinístico da sessão (o discriminador por atacante).
func (x *Secrets) crackSuffix(session string) string {
	d := x.cfg.CrackSuffixDigits
	v := int(binary.BigEndian.Uint32(mac(x.mint.key, []byte("crack-suffix\x00"+session))[:4])) % pow10int(d)
	if v < 0 {
		v += pow10int(d)
	}
	return leftPad(strconv.Itoa(v), d)
}

// crackWord é a palavra de lista da linha (varia por linha, para o dump não repetir a mesma senha).
func (x *Secrets) crackWord(session, rowkey string) string {
	return crackWords[seeded(session, "crack-word", rowkey).intn(len(crackWords))]
}

// crackPlaintext é a senha falsa em texto: palavra da linha + sufixo da sessão.
func (x *Secrets) crackPlaintext(session, rowkey string) string {
	return x.crackWord(session, rowkey) + x.crackSuffix(session)
}

// crackHashFor devolve o password_hash django (pbkdf2_sha256$it$salt$b64) da linha, registra a senha em texto no
// registro (texto -> sessão) e memoriza o hash caro. Devolve "" se o PBKDF2 falhar.
func (x *Secrets) crackHashFor(session, rowkey string) string {
	ck := session + "\x00" + rowkey
	pt := x.crackPlaintext(session, rowkey)
	x.registerCracked(pt, session)

	x.mu.Lock()
	if h, ok := x.crackHashes[ck]; ok {
		x.mu.Unlock()
		return h
	}
	x.mu.Unlock()

	salt := hex.EncodeToString(mac(x.mint.key, []byte("crack-salt\x00"+ck)))[:18]
	dk, err := pbkdf2.Key(sha256.New, pt, []byte(salt), x.cfg.CrackIterations, 32)
	if err != nil {
		return ""
	}
	h := "pbkdf2_sha256$" + strconv.Itoa(x.cfg.CrackIterations) + "$" + salt + "$" + base64.StdEncoding.EncodeToString(dk)

	x.mu.Lock()
	if _, ok := x.crackHashes[ck]; !ok {
		x.crackHashOrd = append(x.crackHashOrd, ck)
		if len(x.crackHashOrd) > maxCrackLedger {
			delete(x.crackHashes, x.crackHashOrd[0])
			x.crackHashOrd = x.crackHashOrd[1:]
		}
	}
	x.crackHashes[ck] = h
	x.mu.Unlock()
	return h
}

func (x *Secrets) registerCracked(plaintext, session string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if r, ok := x.crackLedger[plaintext]; ok && r.session == session {
		return // já registrada (o dump é servido de novo à mesma sessão)
	} else if !ok {
		x.crackOrder = append(x.crackOrder, plaintext)
		if len(x.crackOrder) > maxCrackLedger {
			delete(x.crackLedger, x.crackOrder[0])
			x.crackOrder = x.crackOrder[1:]
		}
	}
	at := x.now()
	x.crackLedger[plaintext] = crackRec{session: session, at: at}
	if x.crackStore != nil {
		// falha de gravação não derruba a resposta: a entrada fica na memória e a próxima carga não a terá
		_ = x.crackStore.Append(CrackEntry{Plaintext: plaintext, Session: session, At: at})
	}
}

// crackShape diz se o texto tem a forma de senha crackável: palavra de crackWords seguida de exatamente
// CrackSuffixDigits dígitos.
func (x *Secrets) crackShape(plaintext string) bool {
	d := x.cfg.CrackSuffixDigits
	if len(plaintext) <= d || len(plaintext) > 64 {
		return false
	}
	suffix := plaintext[len(plaintext)-d:]
	for i := 0; i < d; i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return crackWordSet[plaintext[:len(plaintext)-d]]
}

// AttributeCracked devolve a sessão que recebeu a senha falsa crackável dada, ou "" se o texto não tem a forma
// esperada (palavra de lista + exatamente CrackSuffixDigits dígitos) ou não foi servido por esta zona. O pré-filtro
// barra palpites arbitrários de login antes de consultar o registro, evitando atribuição falsa.
func (x *Secrets) AttributeCracked(plaintext string) string {
	if !x.crackShape(plaintext) {
		return ""
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	r, ok := x.crackLedger[plaintext]
	if !ok || (x.crackTTL > 0 && x.now().Sub(r.at) > x.crackTTL) {
		return ""
	}
	return r.session
}

func gz(body []byte) []byte {
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	_, _ = zw.Write(body)
	_ = zw.Close()
	return b.Bytes()
}

// archive é o backup: dump e .env dentro de um .zip ou de um .tar.gz de verdade. O dump vai pela metade do teto,
// para o arquivo comprimido caber nele com folga.
func (x *Secrets) archive(w world, path string, limit int) FakeResponse {
	dump := x.sqlDump(w, limit/2)
	env := []byte(x.envFile(w, "/.env"))
	mod := time.Unix(w.base+200*86400, 0).UTC()
	l := strings.ToLower(path)
	if strings.HasSuffix(l, ".zip") {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for _, f := range []struct {
			name string
			body []byte
		}{{w.project + "/.env", env}, {w.project + "/backup/" + w.dbName + ".sql", dump}} {
			h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: mod}
			fw, err := zw.CreateHeader(h)
			if err == nil {
				_, _ = fw.Write(f.body)
			}
		}
		_ = zw.Close()
		return fileResponse("application/zip", b.Bytes())
	}
	var t bytes.Buffer
	for _, f := range []struct {
		name string
		body []byte
	}{{w.project + "/.env", env}, {w.project + "/backup/" + w.dbName + ".sql", dump}} {
		writeTar(&t, f.name, f.body, mod)
	}
	t.Write(make([]byte, 1024)) // dois blocos vazios: fim do tar
	if strings.HasSuffix(l, ".tar") {
		return fileResponse("application/x-tar", t.Bytes())
	}
	return fileResponse("application/gzip", gz(t.Bytes()))
}

// writeTar escreve um cabeçalho ustar e o conteúdo, sem archive/tar para não puxar o relógio nem o usuário local.
func writeTar(b *bytes.Buffer, name string, body []byte, mod time.Time) {
	h := make([]byte, 512)
	copy(h[0:100], name)
	copy(h[100:108], "0000644\x00")
	copy(h[108:116], "0001750\x00")
	copy(h[116:124], "0001750\x00")
	copy(h[124:136], octal(int64(len(body)), 11)+"\x00")
	copy(h[136:148], octal(mod.Unix(), 11)+"\x00")
	copy(h[148:156], "        ")
	h[156] = '0'
	copy(h[257:265], "ustar\x0000")
	copy(h[265:297], "deploy")
	copy(h[297:329], "deploy")
	sum := 0
	for _, c := range h {
		sum += int(c)
	}
	copy(h[148:156], octal(int64(sum), 6)+"\x00 ")
	b.Write(h)
	b.Write(body)
	if pad := len(body) % 512; pad != 0 {
		b.Write(make([]byte, 512-pad))
	}
}

func octal(v int64, width int) string {
	s := strconv.FormatInt(v, 8)
	for len(s) < width {
		s = "0" + s
	}
	return s
}

// ---- repositório .git falso ----

type gitObject struct {
	id   string // sha1 em hex
	kind string
	body []byte
}

func newGitObject(kind string, body []byte) gitObject {
	h := sha1.New()
	h.Write([]byte(kind + " " + strconv.Itoa(len(body)) + "\x00"))
	h.Write(body)
	return gitObject{id: hex.EncodeToString(h.Sum(nil)), kind: kind, body: body}
}

// loose é o objeto solto como o git grava em objects/xx/yyyy: cabeçalho e conteúdo comprimidos com zlib.
func (o gitObject) loose() []byte {
	var b bytes.Buffer
	zw := zlib.NewWriter(&b)
	_, _ = zw.Write([]byte(o.kind + " " + strconv.Itoa(len(o.body)) + "\x00"))
	_, _ = zw.Write(o.body)
	_ = zw.Close()
	return b.Bytes()
}

type gitFile struct {
	path string
	blob gitObject
}

type gitCommit struct {
	obj     gitObject
	parent  string
	author  person
	when    int64
	message string
}

type gitRepo struct {
	objects map[string]gitObject
	head    []gitFile // arquivos do último commit, ordenados pelo caminho (para o index)
	commits []gitCommit
}

// repo monta o repositório da sessão: quatro commits; o segundo traz o .env com as credenciais e o terceiro o apaga
// (o vazamento clássico, que só aparece no histórico).
func (x *Secrets) repo(w world) gitRepo {
	rp := gitRepo{objects: map[string]gitObject{}}
	add := func(o gitObject) gitObject { rp.objects[o.id] = o; return o }
	readme := "# " + w.project + "\n\nServiço interno da equipe " + w.org + ".\n\n## Rodar\n\n    cp .env.example .env\n    make up\n"
	example := strings.NewReplacer(x.canary(w, "env-db", 32), "changeme", x.canary(w, "env-aws", 40), "changeme").Replace(x.envFile(w, "/.env.example"))
	compose := "services:\n  app:\n    build: .\n    env_file: .env\n    ports: [\"8080:8080\"]\n  db:\n    image: postgres:15\n    environment:\n      POSTGRES_DB: " + w.dbName + "\n      POSTGRES_USER: " + w.dbUser + "\n"
	dbyml := "production:\n  adapter: postgresql\n  host: db.internal." + w.domain + "\n  database: " + w.dbName + "\n  username: " + w.dbUser + "\n  password: " + x.canary(w, "git-dbyml", 32) + "\n"
	gitignore := "node_modules/\n.env\n*.log\n"
	steps := []struct {
		msg   string
		files map[string]string
	}{
		{"primeira versão", map[string]string{"README.md": readme, ".env.example": example, "docker-compose.yml": compose}},
		{"configuração de produção", map[string]string{"README.md": readme, ".env.example": example, "docker-compose.yml": compose,
			".env": x.envFile(w, "/.env.production"), "config/database.yml": dbyml}},
		{"remove .env do repositório", map[string]string{"README.md": readme, ".env.example": example, "docker-compose.yml": compose,
			"config/database.yml": dbyml, ".gitignore": gitignore}},
		{"ajusta deploy", map[string]string{"README.md": readme + "\n## Deploy\n\nPipeline em deploy/.\n", ".env.example": example,
			"docker-compose.yml": compose, "config/database.yml": dbyml, ".gitignore": gitignore,
			"deploy/deploy.sh": "#!/bin/sh\nset -eu\nssh deploy@app01.internal." + w.domain + " 'cd /srv/" + w.project + " && git pull && make restart'\n"}},
	}
	parent := ""
	for i, st := range steps {
		files := make([]gitFile, 0, len(st.files))
		for p, c := range st.files {
			files = append(files, gitFile{path: p, blob: add(newGitObject("blob", []byte(c)))})
		}
		sort.Slice(files, func(a, b int) bool { return files[a].path < files[b].path })
		tree := buildTree(files, add)
		who := w.people[i%len(w.people)]
		when := w.base + int64(i)*int64(3*86400+i*3671)
		var c strings.Builder
		c.WriteString("tree " + tree.id + "\n")
		if parent != "" {
			c.WriteString("parent " + parent + "\n")
		}
		sig := who.name + " <" + who.email + "> " + strconv.FormatInt(when, 10) + " -0300"
		c.WriteString("author " + sig + "\ncommitter " + sig + "\n\n" + st.msg + "\n")
		obj := add(newGitObject("commit", []byte(c.String())))
		rp.commits = append(rp.commits, gitCommit{obj: obj, parent: parent, author: who, when: when, message: st.msg})
		parent = obj.id
		rp.head = files
	}
	return rp
}

// buildTree monta as árvores (uma por diretório) e devolve a raiz. O git ordena as entradas pelo nome, com "/" no
// fim do nome dos diretórios.
func buildTree(files []gitFile, add func(gitObject) gitObject) gitObject {
	type entry struct {
		name, mode string
		id         string
		dir        bool
	}
	var entries []entry
	subs := map[string][]gitFile{}
	for _, f := range files {
		if i := strings.IndexByte(f.path, '/'); i >= 0 {
			subs[f.path[:i]] = append(subs[f.path[:i]], gitFile{path: f.path[i+1:], blob: f.blob})
			continue
		}
		mode := "100644"
		if strings.HasSuffix(f.path, ".sh") {
			mode = "100755"
		}
		entries = append(entries, entry{name: f.path, mode: mode, id: f.blob.id})
	}
	for d, fs := range subs {
		t := buildTree(fs, add)
		entries = append(entries, entry{name: d, mode: "40000", id: t.id, dir: true})
	}
	key := func(e entry) string {
		if e.dir {
			return e.name + "/"
		}
		return e.name
	}
	sort.Slice(entries, func(a, b int) bool { return key(entries[a]) < key(entries[b]) })
	var b bytes.Buffer
	for _, e := range entries {
		raw, _ := hex.DecodeString(e.id)
		b.WriteString(e.mode + " " + e.name + "\x00")
		b.Write(raw)
	}
	return add(newGitObject("tree", b.Bytes()))
}

// u32 põe n num campo de 32 bits do index do git: o formato guarda segundos, inode e tamanho em 32 bits e quem o lê
// aceita o valor truncado; aqui satura em vez de dar a volta, o que não muda nada nos valores que a jaula gera.
func u32(n int64) uint32 {
	if n < 0 {
		return 0
	}
	if n > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}

// index é o .git/index versão 2 com os arquivos do último commit: é o que o git-dumper lê para achar os objetos.
func (rp gitRepo) index(base int64) []byte {
	var b bytes.Buffer
	b.WriteString("DIRC")
	_ = binary.Write(&b, binary.BigEndian, uint32(2))
	_ = binary.Write(&b, binary.BigEndian, u32(int64(len(rp.head))))
	for i, f := range rp.head {
		start := b.Len()
		t := u32(base + int64(i)*61)
		mode := uint32(0o100644)
		if strings.HasSuffix(f.path, ".sh") {
			mode = 0o100755
		}
		for _, v := range []uint32{t, 0, t, 0, 2049, u32(1_300_000 + int64(i)), mode, 1000, 1000, u32(int64(len(f.blob.body)))} {
			_ = binary.Write(&b, binary.BigEndian, v)
		}
		raw, _ := hex.DecodeString(f.blob.id)
		b.Write(raw)
		_ = binary.Write(&b, binary.BigEndian, uint16(min(len(f.path), 0xfff)))
		b.WriteString(f.path)
		// entrada com 1 a 8 bytes nulos até múltiplo de 8
		pad := 8 - (b.Len()-start)%8
		b.Write(make([]byte, pad))
	}
	sum := sha1.Sum(b.Bytes())
	b.Write(sum[:])
	return b.Bytes()
}

var reGitObject = regexp.MustCompile(`^objects/([0-9a-f]{2})/([0-9a-f]{38})$`)

// git responde o caminho dentro de .git (o que vem depois de "/.git/", em qualquer profundidade).
func (x *Secrets) git(w world, path string) FakeResponse {
	l := strings.ToLower(path)
	i := strings.LastIndex(l, "/.git/")
	if i < 0 {
		return FakeResponse{Status: 403, Headers: map[string]string{"content-type": "text/plain"}, Body: []byte("Forbidden\n")}
	}
	rel := path[i+len("/.git/"):]
	rp := x.repo(w)
	last := rp.commits[len(rp.commits)-1]
	text := func(s string) FakeResponse { return fileResponse("text/plain", []byte(s)) }
	switch rel {
	case "HEAD":
		return text("ref: refs/heads/main\n")
	case "ORIG_HEAD", "refs/heads/main", "refs/remotes/origin/main", "refs/remotes/origin/HEAD":
		if rel == "refs/remotes/origin/HEAD" {
			return text("ref: refs/remotes/origin/main\n")
		}
		if rel == "ORIG_HEAD" {
			return text(last.parent + "\n")
		}
		return text(last.obj.id + "\n")
	case "packed-refs":
		return text("# pack-refs with: peeled fully-peeled sorted \n" + last.obj.id + " refs/remotes/origin/main\n")
	case "config":
		return text("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n" +
			"[remote \"origin\"]\n\turl = https://deploy:" + x.canary(w, "git-remote", 40) + "@git." + w.domain + "/" + w.org + "/" + w.project + ".git\n" +
			"\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")
	case "description":
		return text("Unnamed repository; edit this file 'description' to name the repository.\n")
	case "COMMIT_EDITMSG":
		return text(last.message + "\n")
	case "FETCH_HEAD":
		return text(last.obj.id + "\t\tbranch 'main' of https://git." + w.domain + "/" + w.org + "/" + w.project + "\n")
	case "info/exclude":
		return text("# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n")
	case "info/refs":
		return text(last.obj.id + "\trefs/heads/main\n")
	case "objects/info/packs":
		return text("\n")
	case "index":
		return fileResponse("application/octet-stream", rp.index(rp.commits[len(rp.commits)-1].when))
	case "logs/HEAD", "logs/refs/heads/main":
		var b strings.Builder
		prev := strings.Repeat("0", 40)
		for _, c := range rp.commits {
			kind := "commit"
			if c.parent == "" {
				kind = "commit (initial)"
			}
			b.WriteString(prev + " " + c.obj.id + " " + c.author.name + " <" + c.author.email + "> " + strconv.FormatInt(c.when, 10) + " -0300\t" + kind + ": " + c.message + "\n")
			prev = c.obj.id
		}
		return text(b.String())
	}
	if m := reGitObject.FindStringSubmatch(rel); m != nil {
		if o, ok := rp.objects[m[1]+m[2]]; ok {
			return fileResponse("application/octet-stream", o.loose())
		}
	}
	return gitNotFound()
}

// secretHeaders são os cabeçalhos em que a zona procura uma credencial falsa usada de volta (BK-TRAP19).
var secretHeaders = []string{"authorization", "cookie", "x-api-key", "x-auth-token", "proxy-authorization"}

// SecretHeaders lista os cabeçalhos conferidos.
func SecretHeaders() []string { return append([]string(nil), secretHeaders...) }

// UsedCanary procura, nos valores dados (cabeçalhos e query), uma credencial falsa desta zona e devolve a sessão
// que a recebeu ("" se nenhuma, ou se o canary não é desta instalação).
func (x *Secrets) UsedCanary(values ...string) (session string, found bool) {
	for _, v := range values {
		if s, ok := x.mint.FindBcrypt(v); ok { // hash falso do dump, tentado como senha (BK-TRAP27)
			return s, true
		}
		for _, piece := range notToken.Split(v, -1) {
			// o canary pode vir depois de um prefixo do formato imitado (npm_, base64:): até 8 posições
			for off := 0; off <= 8 && off+CanaryLength <= len(piece) && len(piece) <= 512; off++ {
				if x.mint.IsCanary(piece[off:]) {
					return x.mint.Attribute(piece[off:]), true
				}
			}
			// senha falsa crackável do dump, usada de volta contra a aplicação (BK-TRAP23)
			if s := x.AttributeCracked(piece); s != "" {
				return s, true
			}
		}
	}
	return "", false
}
