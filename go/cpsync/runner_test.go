// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeTarget struct {
	mu      sync.Mutex
	applied []string // ids das rotas de cada aplicação
	tags    []string
	stale   bool
	fail    error
}

func (f *fakeTarget) ApplyPolicy(routes []any, tag string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	var ids []string
	for _, r := range routes {
		ids = append(ids, r.(map[string]any)["id"].(string))
	}
	f.applied = append(f.applied, strings.Join(ids, ","))
	f.tags = append(f.tags, tag)
	return nil
}

func (f *fakeTarget) SetPolicyStale(s bool) { f.mu.Lock(); f.stale = s; f.mu.Unlock() }

type fakeFetcher struct {
	body []byte
	err  error
}

func (f *fakeFetcher) Fetch(context.Context) ([]byte, error) { return f.body, f.err }

type memSink struct {
	mu     sync.Mutex
	events []map[string]string
}

func (m *memSink) Event(kind string, fields map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := map[string]string{"event": kind}
	for k, v := range fields {
		e[k] = v
	}
	m.events = append(m.events, e)
}

func (m *memSink) kinds() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, e := range m.events {
		out = append(out, e["event"])
	}
	return out
}

type world struct {
	f       fixture
	dir     string
	now     time.Time
	target  *fakeTarget
	fetch   *fakeFetcher
	sink    *memSink
	changes *ChangeLog
}

func newWorld(t *testing.T) *world {
	f := newFixture(t)
	dir := t.TempDir()
	cl, err := OpenChangeLog(filepath.Join(dir, "changes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	return &world{f: f, dir: dir, now: f.now, target: &fakeTarget{}, fetch: &fakeFetcher{err: errors.New("fora do ar")}, sink: &memSink{}, changes: cl}
}

func (w *world) runner(t *testing.T) *Runner {
	t.Helper()
	r, err := NewRunner(RunnerOptions{Floor: w.f.floor, Baseline: w.f.initial, Store: NewStore(w.dir), Fetcher: w.fetch,
		Target: w.target, Sink: w.sink, Changes: w.changes, CRL: NewCRLExtension(), Clock: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Critério 3: com o control plane fora do ar o gate segue até nextUpdate; depois, enforce recusa com alarme.
func TestRunnerKeepsLastValidThenFailsClosedWithAlarm(t *testing.T) {
	w := newWorld(t)
	r := w.runner(t)
	ctx := context.Background()
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control), nil
	if d := r.Tick(ctx); d.Kind != KindApply {
		t.Fatalf("%s %s", d.Kind, d.Reason)
	}
	if len(w.target.applied) != 1 || w.target.applied[0] != "pix,accounts" || r.Stale() {
		t.Fatalf("não aplicou: %+v", w.target)
	}
	if r.JWKS() == "" || !strings.Contains(r.JWKS(), `"kid":"idp-1"`) {
		t.Fatalf("JWKS do bundle: %q", r.JWKS())
	}
	if _, err := os.Stat(filepath.Join(w.dir, "bundle.json")); err != nil {
		t.Fatal("bundle não gravado:", err)
	}

	// control plane fora do ar, ainda antes do prazo
	w.fetch.body, w.fetch.err = nil, errors.New("connection refused")
	w.now = w.now.Add(23 * time.Hour)
	if d := r.Tick(ctx); d.Reason != "fetch.UNAVAILABLE" || r.Stale() || w.target.stale {
		t.Fatalf("antes do prazo: %s %s stale=%v", d.Kind, d.Reason, r.Stale())
	}
	// passou o nextUpdate
	w.now = w.now.Add(2 * time.Hour)
	r.Tick(ctx)
	r.Tick(ctx)
	if !r.Stale() || !w.target.stale {
		t.Fatal("depois do prazo a política não ficou vencida")
	}
	stale := 0
	for _, k := range w.sink.kinds() {
		if k == "cpsync.stale" {
			stale++
		}
	}
	if stale != 1 {
		t.Fatalf("um alarme por vencimento, vi %d: %v", stale, w.sink.kinds())
	}

	// volta com bundle novo
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(2, w.now.Add(-time.Minute), w.now.Add(24*time.Hour)), w.f.control), nil
	if d := r.Tick(ctx); d.Kind != KindApply || r.Stale() || w.target.stale {
		t.Fatalf("recuperação: %s %s", d.Kind, d.Reason)
	}
}

func TestRunnerRefusesReplayAndKeepsGateUntouched(t *testing.T) {
	w := newWorld(t)
	r := w.runner(t)
	ctx := context.Background()
	v1 := signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control)
	v2 := signBundle(t, w.f.payload(2, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control)
	w.fetch.body, w.fetch.err = v2, nil
	r.Tick(ctx)
	w.fetch.body = v2
	if d := r.Tick(ctx); d.Kind != KindUnchanged {
		t.Fatalf("reenvio: %s %s", d.Kind, d.Reason)
	}
	w.fetch.body = v1
	if d := r.Tick(ctx); d.Reason != "bundle.ROLLBACK" {
		t.Fatalf("replay: %s %s", d.Kind, d.Reason)
	}
	if len(w.target.applied) != 1 {
		t.Fatalf("gate mexido por reenvio ou replay: %v", w.target.applied)
	}
	if k := w.sink.kinds(); k[len(k)-1] != "cpsync.refused" {
		t.Fatalf("recusa sem evento: %v", k)
	}

	// reinício: o bundle gravado volta e o replay continua recusado
	r2 := w.runner(t)
	if r2.Current() == nil || r2.Current().Version != 2 || len(w.target.applied) != 2 {
		t.Fatalf("não recarregou o bundle gravado: %+v", w.target.applied)
	}
	w.fetch.body = v1
	if d := r2.Tick(ctx); d.Reason != "bundle.ROLLBACK" {
		t.Fatalf("replay depois do reinício: %s %s", d.Kind, d.Reason)
	}
}

func TestRunnerLoadsExpiredStoredBundleAsStale(t *testing.T) {
	w := newWorld(t)
	b := signBundle(t, w.f.payload(3, w.now.Add(-2*time.Hour), w.now.Add(time.Hour)), w.f.control)
	if err := NewStore(w.dir).Save(b); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(2 * time.Hour)
	r := w.runner(t)
	if r.Current() == nil || r.Current().Version != 3 || !r.Stale() || !w.target.stale {
		t.Fatalf("bundle vencido gravado: current=%v stale=%v", r.Current(), r.Stale())
	}
}

func TestRunnerGraceWindowHasLocalCap(t *testing.T) {
	w := newWorld(t)
	r := w.runner(t)
	// nextUpdate em 20 dias, mas o teto local é 7 dias a partir de issued
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(20*24*time.Hour)), w.f.control), nil
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatal(d.Reason)
	}
	w.fetch.body, w.fetch.err = nil, errors.New("fora")
	w.now = w.now.Add(7*24*time.Hour - 2*time.Hour)
	r.Tick(context.Background())
	if r.Stale() {
		t.Fatal("vencido antes do teto")
	}
	w.now = w.now.Add(2 * time.Hour)
	r.Tick(context.Background())
	if !r.Stale() {
		t.Fatal("teto local não valeu")
	}
}

// BK-R15: cada mudança aplicada fica no registro local com versão, resumo do diff e signatário, e vai ao SIEM.
func TestChangeLogRecordsVersionDiffAndSigner(t *testing.T) {
	w := newWorld(t)
	r := w.runner(t)
	ctx := context.Background()
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control), nil
	r.Tick(ctx)
	monitor := map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2",
		"mode": "monitor", "owner": "team-payments", "setAt": w.now.Add(-time.Hour).UTC().Format(time.RFC3339), "expiresAt": w.now.Add(48 * time.Hour).UTC().Format(time.RFC3339)}
	w.fetch.body = signBundle(t, w.f.payload(2, w.now.Add(-time.Minute), w.now.Add(24*time.Hour), monitor,
		map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dpop"}), w.f.control, w.f.local)
	if d := r.Tick(ctx); d.Kind != KindApply || !d.Loosening {
		t.Fatalf("%s %s %v", d.Kind, d.Reason, d.Loosening)
	}
	_ = w.changes.Close()
	raw, err := os.ReadFile(filepath.Join(w.dir, "changes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(ls) != 2 {
		t.Fatalf("duas mudanças, %d linhas: %s", len(ls), raw)
	}
	for _, want := range []string{`"version":2`, `"prev_version":1`, `"loosening":true`, `"role":"local"`, `"role":"control"`, `~pix`} {
		if !strings.Contains(ls[1], want) {
			t.Fatalf("registro sem %s: %s", want, ls[1])
		}
	}
	if n := VerifyChangeLog(ls); n != 0 {
		t.Fatalf("cadeia do registro quebrada na linha %d", n)
	}
	forged := []string{ls[0], strings.Replace(ls[1], `"loosening":true`, `"loosening":false`, 1)}
	if VerifyChangeLog(forged) != 2 {
		t.Fatal("registro adulterado passou")
	}
	var applied map[string]string
	for _, e := range w.sink.events {
		if e["event"] == "cpsync.applied" && e["version"] == "2" {
			applied = e
		}
	}
	if applied == nil || applied["loosening"] != "true" || !strings.Contains(applied["signers"], "local:") || !strings.Contains(applied["diff"], "~pix") {
		t.Fatalf("evento ao SIEM: %v", w.sink.events)
	}
}

func TestRunnerKeepsOldPolicyWhenGateRefuses(t *testing.T) {
	w := newWorld(t)
	r := w.runner(t)
	w.target.fail = errors.New("rota ambígua")
	w.fetch.body, w.fetch.err = signBundle(t, w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour)), w.f.control), nil
	if d := r.Tick(context.Background()); d.Kind != KindRefuse || d.Reason != "bundle.POLICY_REJECTED" {
		t.Fatalf("%s %s", d.Kind, d.Reason)
	}
	if r.Current() != nil {
		t.Fatal("estado avançou sem o gate aplicar")
	}
	if _, err := os.Stat(filepath.Join(w.dir, "bundle.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("gravou bundle que o gate recusou")
	}
}

func TestStoreWritesAtomically(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	if _, err := s.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("store vazio devia dar ErrNotExist")
	}
	if err := s.Save([]byte("primeiro")); err != nil {
		t.Fatal(err)
	}
	if err := s.Save([]byte("segundo")); err != nil {
		t.Fatal(err)
	}
	b, err := s.Load()
	if err != nil || string(b) != "segundo" {
		t.Fatalf("%q %v", b, err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".bundle") {
			t.Fatalf("arquivo temporário sobrou: %s", e.Name())
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "bundle.json")); fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("permissão aberta: %v", fi.Mode())
	}
}

// O CRL do bundle aplicado entra na extensão que recusa certificado revogado.
func TestRunnerFeedsCRL(t *testing.T) {
	w := newWorld(t)
	crl := NewCRLExtension()
	r, err := NewRunner(RunnerOptions{Floor: w.f.floor, Baseline: w.f.initial, Store: NewStore(w.dir), Fetcher: w.fetch,
		Target: w.target, Sink: w.sink, CRL: crl, Clock: func() time.Time { return w.now }})
	if err != nil {
		t.Fatal(err)
	}
	p := w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour))
	x5t := b64u.EncodeToString(make([]byte, 32))
	p["crl"] = map[string]any{"revoked": []any{x5t}}
	w.fetch.body, w.fetch.err = signBundle(t, p, w.f.control), nil
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatal(d.Reason)
	}
	if !crl.Revoked(x5t) || crl.Revoked(b64u.EncodeToString(make([]byte, 31))) {
		t.Fatal("CRL não chegou à extensão")
	}
}

// The applied bundle's posture reaches the posture target (the gate writes
// the l7 runtime layer with it); a failure to write is an alarm, never silent.
func TestRunnerAppliesPosture(t *testing.T) {
	w := newWorld(t)
	var got []PostureSpec
	fail := false
	r, err := NewRunner(RunnerOptions{Floor: w.f.floor, Baseline: w.f.initial, Store: NewStore(w.dir), Fetcher: w.fetch,
		Target: w.target, Sink: w.sink, Clock: func() time.Time { return w.now },
		Posture: func(p PostureSpec) error {
			got = append(got, p)
			if fail {
				return errors.New("disk full")
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	p := w.f.payload(1, w.now.Add(-time.Hour), w.now.Add(24*time.Hour))
	pol := p["policy"].(map[string]any)
	pol["posture"] = map[string]any{"value": "paranoia", "owner": "soc-oncall", "reviewBy": w.now.Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)}
	w.fetch.body, w.fetch.err = signBundle(t, p, w.f.control), nil
	if d := r.Tick(context.Background()); d.Kind != KindApply {
		t.Fatalf("%s %s", d.Kind, d.Reason)
	}
	if len(got) != 1 || !got[0].Paranoia() || got[0].Owner != "soc-oncall" {
		t.Fatalf("posture %+v", got)
	}
	fail = true
	p["version"] = int64(2)
	w.fetch.body = signBundle(t, p, w.f.control)
	r.Tick(context.Background())
	found := false
	for _, k := range w.sink.kinds() {
		if k == "cpsync.posture_failed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no alarm: %v", w.sink.kinds())
	}
}

// Floor option: loosening always needs the second signature. "two" is still accepted; "one" asks for the
// removed paranoia exception and, like any other value, is an invalid floor.
func TestUnderAttackLooseningOption(t *testing.T) {
	cf := loadContract(t)
	m := map[string]any{}
	for k, v := range cf.floor {
		m[k] = v
	}
	m["underAttackLoosening"] = "two"
	if _, err := FloorFromJSON(m, cf.org); err != nil {
		t.Fatalf("two: %v", err)
	}
	for _, bad := range []string{"one", "zero"} {
		m["underAttackLoosening"] = bad
		if _, err := FloorFromJSON(m, cf.org); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
	for _, c := range cf.cases {
		if c["id"] != "loosen-under-attack-one-signature" {
			continue
		}
		s, err := StateFromJSON(c["state"].(map[string]any))
		if err != nil {
			t.Fatal(err)
		}
		m["underAttackLoosening"] = "two"
		fl2, _ := FloorFromJSON(m, cf.org)
		if d := Verify([]byte(c["bundle"].(string)), s, fl2, time.Unix(cf.now, 0)); d.Reason != "floor.SECOND_SIGNATURE" {
			t.Fatalf("two still lets one signature loosen: %+v", d)
		}
		return
	}
	t.Fatal("case not found")
}

func TestPolicyChangesPreview(t *testing.T) {
	st, err := BaselineFromGateConfig(`{"routes":[{"id":"pix","match":"/pix/**","require":"dpop+device"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	same := map[string]any{"antiDowngrade": true, "routes": []any{map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device"}}}
	if l, err := PolicyChanges(st, same); err != nil || len(l) != 0 {
		t.Fatalf("same policy: %v %v", l, err)
	}
	loose := map[string]any{"antiDowngrade": true, "routes": []any{map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop"}}}
	if l, err := PolicyChanges(st, loose); err != nil || len(l) != 1 {
		t.Fatalf("loosening: %v %v", l, err)
	}
	if _, err := PolicyChanges(st, map[string]any{"antiDowngrade": true, "routes": []any{}, "extra": 1}); err == nil {
		t.Fatal("unknown member accepted")
	}
	if _, err := PolicyChanges(st, map[string]any{"antiDowngrade": false, "routes": []any{}}); err == nil {
		t.Fatal("anti-downgrade off accepted")
	}
}
