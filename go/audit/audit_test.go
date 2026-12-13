// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

type fixedClock struct{ t time.Time }

func (c *fixedClock) now() time.Time { return c.t }

func testKey(seed byte) ed25519.PrivateKey {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return ed25519.NewKeyFromSeed(s)
}

func openTrail(t *testing.T, dir string, every int, clk *fixedClock) *Trail {
	t.Helper()
	tr, err := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), CheckpointEvery: every,
		CheckpointInterval: time.Hour, MaxSegmentBytes: 1 << 20, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func keys() map[string]ed25519.PublicKey {
	return map[string]ed25519.PublicKey{"k1": testKey(1).Public().(ed25519.PublicKey)}
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// TT-07: a mesma cadeia do log de decisão do gate (BK-X31, BK-T40).
func TestHashIsTheGateDecisionLogChain(t *testing.T) {
	// valor de referência: base64url(SHA-256("g\n{\"v\":1}")), calculado fora (printf 'g\n{"v":1}' | sha256sum).
	if got := Hash("g", `{"v":1}`); got != "_q7nu9NS_JwIORIEik5Vs2xPkTXPV1_0EEsWhzZqoKM" {
		t.Fatalf("hash %s", got)
	}
}

func TestTrailChainsAndVerifies(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr := openTrail(t, dir, 3, clk)
	for i, k := range []string{"a", "b", "c", "d"} {
		if _, err := tr.Append("panel.siem_destination_changed", []Field{{"actor", "op-" + k}, {"n", int64(i)}, {"ok", true}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	if len(files) != 1 {
		t.Fatalf("um segmento, há %v", files)
	}
	ls := readLines(t, files[0])
	// segmento, a, b, checkpoint (3 linhas antes), c, d, checkpoint do Close
	if len(ls) != 7 {
		t.Fatalf("7 linhas, li %d:\n%s", len(ls), strings.Join(ls, "\n"))
	}
	if !strings.Contains(ls[3], `"type":"audit.checkpoint"`) || !strings.Contains(ls[3], `"at_seq":3`) {
		t.Fatalf("checkpoint na 4ª linha: %s", ls[3])
	}
	r := VerifyFiles(Genesis("t1"), files, keys())
	if r.BrokenAt != 0 || r.Err != "" || r.Lines != 7 || r.Checkpoints != 2 || r.LastCheckpointSeq != 6 {
		t.Fatalf("relatório: %+v", r)
	}
}

func TestVerifyFindsEditDeleteReorderAndBadCheckpoint(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr := openTrail(t, dir, 1000, clk)
	for _, k := range []string{"a", "b", "c"} {
		if _, err := tr.Append("deceive.mode_change", []Field{{"route", k}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	ls := readLines(t, files[0])
	g := Genesis("t1")
	if r := VerifyLines(g, ls, keys()); r.BrokenAt != 0 {
		t.Fatalf("íntegra: %+v", r)
	}
	edited := append([]string{}, ls...)
	edited[2] = strings.Replace(edited[2], `"route":"b"`, `"route":"x"`, 1)
	if r := VerifyLines(g, edited, keys()); r.BrokenAt != 3 {
		t.Fatalf("editada quebra na 3: %+v", r)
	}
	if r := VerifyLines(g, []string{ls[0], ls[1], ls[3], ls[4]}, keys()); r.BrokenAt != 3 {
		t.Fatalf("apagada quebra na 3: %+v", r)
	}
	if r := VerifyLines(g, []string{ls[0], ls[2], ls[1], ls[3], ls[4]}, keys()); r.BrokenAt != 2 {
		t.Fatalf("reordenada quebra na 2: %+v", r)
	}
	other := map[string]ed25519.PublicKey{"k1": testKey(2).Public().(ed25519.PublicKey)}
	if r := VerifyLines(g, ls, other); r.BrokenAt != 5 || !strings.Contains(r.Err, "signature") {
		t.Fatalf("checkpoint com chave errada quebra na 5: %+v", r)
	}
	if r := VerifyLines(g, ls, map[string]ed25519.PublicKey{}); r.BrokenAt != 5 || !strings.Contains(r.Err, "unknown key") {
		t.Fatalf("checkpoint com chave desconhecida: %+v", r)
	}
	if r := VerifyLines("outra", ls, keys()); r.BrokenAt != 1 {
		t.Fatalf("gênese errada quebra na 1: %+v", r)
	}
}

func TestSegmentsContinueChainAndReopenResumes(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr, err := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), CheckpointEvery: 1000,
		CheckpointInterval: time.Hour, MaxSegmentBytes: 600, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if _, err := tr.Append("fence.command", []Field{{"action", strings.Repeat("x", 40)}, {"i", int64(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr2 := openTrail(t, dir, 1000, clk)
	if _, err := tr2.Append("fence.command", []Field{{"action", "after-reopen"}}); err != nil {
		t.Fatal(err)
	}
	if err := tr2.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	if len(files) < 3 {
		t.Fatalf("esperava vários segmentos, há %d", len(files))
	}
	r := VerifyFiles(Genesis("t1"), files, keys())
	if r.BrokenAt != 0 || r.Err != "" {
		t.Fatalf("cadeia entre segmentos: %+v", r)
	}
}

func TestTornTailIsRecordedNotHidden(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr := openTrail(t, dir, 1000, clk)
	if _, err := tr.Append("panel.siem_test", []Field{{"result", "ok"}}); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	f, _ := os.OpenFile(files[0], os.O_APPEND|os.O_WRONLY, 0o600)
	if _, err := f.WriteString(`{"v":1,"seq":99,"partial`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	tr2 := openTrail(t, dir, 1000, clk)
	if err := tr2.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ = filepath.Glob(filepath.Join(dir, "t1-*.log"))
	all := []string{}
	for _, p := range files {
		all = append(all, readLines(t, p)...)
	}
	if r := VerifyLines(Genesis("t1"), all, keys()); r.BrokenAt != 0 {
		t.Fatalf("depois do corte: %+v\n%s", r, strings.Join(all, "\n"))
	}
	if !strings.Contains(strings.Join(all, "\n"), `"type":"audit.torn_tail","bytes":24`) {
		t.Fatalf("corte não registrado:\n%s", strings.Join(all, "\n"))
	}
}

func TestReopenRefusesBrokenTrail(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr := openTrail(t, dir, 1000, clk)
	if _, err := tr.Append("panel.siem_test", []Field{{"result", "ok"}}); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	tamperFile(t, dir, filepath.Base(files[0]), `"result":"ok"`, `"result":"no"`)
	if _, err := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), Clock: clk.now}); err == nil {
		t.Fatal("trilha adulterada não pode ser continuada em silêncio")
	}
}

func TestRetentionRemovesOnlyCoveredOldSegments(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr, _ := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), CheckpointEvery: 2,
		CheckpointInterval: time.Hour, MaxSegmentBytes: 700, Clock: clk.now})
	for i := 0; i < 10; i++ {
		if _, err := tr.Append("fence.command", []Field{{"action", strings.Repeat("y", 40)}}); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	clk.t = clk.t.Add(500 * 24 * time.Hour)
	removed, err := tr.Retain(400 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	after, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	for _, r := range removed {
		if _, err := os.Stat(filepath.Join(dir, r)); err == nil {
			t.Fatalf("%s ainda existe", r)
		}
	}
	if len(removed) == 0 || len(after) < len(before)-len(removed) {
		t.Fatalf("removidos %v; antes %d, depois %d", removed, len(before), len(after))
	}
	for _, p := range after {
		if p == before[len(before)-1] {
			goto kept
		}
	}
	t.Fatal("o segmento atual nunca é removido")
kept:
	r := VerifyFiles(Genesis("t1"), after, keys())
	if r.BrokenAt != 0 || !r.StartsAfterRetention {
		t.Fatalf("depois da retenção: %+v", r)
	}
	all := ""
	for _, p := range after {
		b, _ := os.ReadFile(filepath.Clean(p))
		all += string(b)
	}
	if !strings.Contains(all, `"type":"audit.retention"`) {
		t.Fatal("retenção sem linha de auditoria")
	}
}

func TestCheckpointCallbackAndInterval(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	var got []Checkpoint
	tr, _ := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), CheckpointEvery: 1000,
		CheckpointInterval: 5 * time.Minute, Clock: clk.now, OnCheckpoint: func(c Checkpoint) { got = append(got, c) }})
	if _, err := tr.Append("panel.siem_test", nil); err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(6 * time.Minute)
	if _, err := tr.Append("panel.siem_test", nil); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Key != "k1" || got[0].Trail != "t1" || len(got[0].Sig) == 0 {
		t.Fatalf("checkpoints: %+v", got)
	}
	if !got[0].Verify(testKey(1).Public().(ed25519.PublicKey)) {
		t.Fatal("assinatura do checkpoint")
	}
}

func FuzzVerifyNeverPanics(f *testing.F) {
	f.Add(`{"v":1,"seq":1,"prev":"g","hash":"x"}`)
	f.Add(`{"v":1,"seq":1,"type":"audit.checkpoint","sig":"","prev":"g","hash":"x"}`)
	f.Fuzz(func(t *testing.T, s string) {
		VerifyLines("g", strings.Split(s, "\n"), keys())
	})
}

// BK-T43: a linha audit.retention só autoriza o início fora da gênese se um checkpoint assinado posterior a cobrir;
// sem isso quem apaga segmentos novos acrescenta uma retenção forjada (hash recalculado não precisa de chave).
func TestRetentionNeedsCoveringCheckpoint(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr, _ := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), CheckpointEvery: 2,
		CheckpointInterval: time.Hour, MaxSegmentBytes: 700, Clock: clk.now})
	for i := 0; i < 10; i++ {
		if _, err := tr.Append("fence.command", []Field{{"action", strings.Repeat("y", 40)}, {"port", int64(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	if len(segs) < 3 {
		t.Fatalf("segmentos %d", len(segs))
	}
	start, err := firstPrev(readLines(t, segs[1])[0])
	if err != nil {
		t.Fatal(err)
	}
	ls := readLines(t, segs[len(segs)-1])
	prev, seq := "", uint64(0)
	if _, h, ok := split(ls[len(ls)-1]); ok {
		prev = h
	}
	for _, ln := range ls {
		if m, err := jsonstrict.ParseObject(ln); err == nil {
			seq, _ = asUint(m["seq"])
		}
	}
	body, err := render(seq+1, "2027-01-15T08:00:00.000Z", "audit.retention", []Field{{"removed", "t1-000001.log"},
		{"through_seq", uint64(0)}, {"through_hash", start}, {"keep_days", int64(400)}}, prev)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(segs[len(segs)-1], os.O_APPEND|os.O_WRONLY, 0o600)
	if _, err := f.WriteString(body + `,"hash":"` + Hash(prev, body) + `"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if r := VerifyFiles(Genesis("t1"), segs[1:], keys()); r.BrokenAt == 0 {
		t.Fatalf("retenção forjada sem checkpoint aceita: %+v", r)
	}
}

// A retenção legítima é coberta já ao ser gravada: a trilha aberta (sem Close) verifica.
func TestRetentionVerifiesWhileTrailOpen(t *testing.T) {
	dir := t.TempDir()
	clk := &fixedClock{time.Unix(1_800_000_000, 0).UTC()}
	tr, _ := Open(dir, Options{ID: "t1", Signer: NewEd25519Signer("k1", testKey(1)), CheckpointEvery: 1000,
		CheckpointInterval: time.Hour, MaxSegmentBytes: 700, Clock: clk.now})
	defer func() {
		if err := tr.Close(); err != nil {
			t.Error(err)
		}
	}()
	for i := 0; i < 10; i++ {
		if _, err := tr.Append("fence.command", []Field{{"action", strings.Repeat("y", 40)}}); err != nil {
			t.Fatal(err)
		}
		if i == 7 {
			if err := tr.Checkpoint(); err != nil {
				t.Fatal(err)
			}
		}
	}
	clk.t = clk.t.Add(500 * 24 * time.Hour)
	removed, err := tr.Retain(400 * 24 * time.Hour)
	if err != nil || len(removed) == 0 {
		t.Fatalf("retain %v %v", removed, err)
	}
	after, _ := filepath.Glob(filepath.Join(dir, "t1-*.log"))
	if r := VerifyFiles(Genesis("t1"), after, keys()); r.BrokenAt != 0 || !r.StartsAfterRetention {
		t.Fatalf("retenção legítima com a trilha aberta: %+v", r)
	}
}

// tamperFile troca a primeira ocorrência de old por new no arquivo name de dir, lido e gravado por os.Root:
// a adulteração que o teste faz fica presa ao diretório temporário dele.
func tamperFile(t *testing.T, dir, name, old, new string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(name, []byte(strings.Replace(string(b), old, new, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}
