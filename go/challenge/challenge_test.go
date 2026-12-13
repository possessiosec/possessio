// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type replay struct{ seen map[string]bool }

func (r *replay) FirstSeen(a, b string, _ time.Duration) (bool, error) {
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	k := a + "|" + b
	if r.seen[k] {
		return false, nil
	}
	r.seen[k] = true
	return true, nil
}

type downReplay struct{}

func (downReplay) FirstSeen(string, string, time.Duration) (bool, error) {
	return false, errors.New("fora")
}

func engine(t *testing.T, cfg Config, attack bool) (*Engine, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	e, err := New(cfg, Options{Key: testKey, Clock: c.now, Replay: &replay{}, Posture: StaticPosture(attack)})
	if err != nil {
		t.Fatal(err)
	}
	return e, c
}

func req(subject string, h map[string]string) Request {
	m := map[string][]string{}
	for k, v := range h {
		m[k] = []string{v}
	}
	return Request{Subject: subject, Headers: m}
}

// solveFor responde ao desafio que a resposta trouxe.
func solveFor(t *testing.T, o Outcome) string {
	t.Helper()
	c := o.ResponseHeaders[HeaderChallenge]
	if c == "" {
		t.Fatalf("sem desafio: %+v", o)
	}
	tok := strings.TrimPrefix(c, "pow ")
	n, err := Solve(tok, 1<<24)
	if err != nil {
		t.Fatal(err)
	}
	return tok + "~" + n
}

func TestDefaultIsNativeOnlyUnderAttack(t *testing.T) {
	cfg, err := ParseConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider != "native" || cfg.When != "under-attack" {
		t.Fatalf("padrão: %+v", cfg)
	}
	e, _ := engine(t, cfg, false)
	if o := e.Evaluate(req("jkt:a", nil)); !o.Pass {
		t.Fatalf("fora do ataque o padrão não desafia: %+v", o)
	}
	e, _ = engine(t, cfg, true)
	o := e.Evaluate(req("jkt:a", nil))
	if o.Pass || o.Reason != "challenge.REQUIRED" || !strings.HasPrefix(o.ResponseHeaders[HeaderChallenge], "pow v1.") {
		t.Fatalf("sob ataque o padrão desafia com prova de trabalho: %+v", o)
	}
}

func TestSolvedChallengePassesOnceAndIssuesPass(t *testing.T) {
	e, _ := engine(t, mustCfg(t, nil), true)
	sol := solveFor(t, e.Evaluate(req("jkt:a", nil)))
	o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol}))
	if !o.Pass || o.ResponseHeaders[HeaderPass] == "" {
		t.Fatalf("solução válida passa e devolve passe: %+v", o)
	}
	pass := o.ResponseHeaders[HeaderPass]
	if o2 := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})); o2.Pass || o2.Reason != "challenge.REPLAY" {
		t.Fatalf("a mesma solução não vale duas vezes: %+v", o2)
	}
	if o3 := e.Evaluate(req("jkt:a", map[string]string{HeaderPass: pass})); !o3.Pass || o3.ResponseHeaders[HeaderPass] != "" {
		t.Fatalf("passe válido passa sem novo desafio: %+v", o3)
	}
}

func TestBindingToSubject(t *testing.T) {
	e, _ := engine(t, mustCfg(t, nil), true)
	sol := solveFor(t, e.Evaluate(req("jkt:a", nil)))
	if o := e.Evaluate(req("jkt:b", map[string]string{HeaderSolution: sol})); o.Pass || o.Reason != "challenge.INVALID" {
		t.Fatalf("solução de outra chave é recusada: %+v", o)
	}
	sol = solveFor(t, e.Evaluate(req("jkt:a", nil)))
	pass := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})).ResponseHeaders[HeaderPass]
	if o := e.Evaluate(req("jkt:b", map[string]string{HeaderPass: pass})); o.Pass {
		t.Fatalf("passe de outra chave é recusado: %+v", o)
	}
}

func TestExpiry(t *testing.T) {
	e, c := engine(t, mustCfg(t, nil), true)
	sol := solveFor(t, e.Evaluate(req("jkt:a", nil)))
	c.add(121 * time.Second)
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})); o.Pass || o.Reason != "challenge.EXPIRED" {
		t.Fatalf("desafio vencido: %+v", o)
	}
	sol = solveFor(t, e.Evaluate(req("jkt:a", nil)))
	pass := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})).ResponseHeaders[HeaderPass]
	c.add(301 * time.Second) // passe sob ataque dura até 300 s por padrão
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderPass: pass})); o.Pass {
		t.Fatalf("passe vencido: %+v", o)
	}
}

func TestTamperedAndWrongKeyRefused(t *testing.T) {
	e, _ := engine(t, mustCfg(t, nil), true)
	sol := solveFor(t, e.Evaluate(req("jkt:a", nil)))
	tok, nonce, _ := strings.Cut(sol, "~")
	parts := strings.Split(tok, ".")
	bad := parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])) + "~" + nonce
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: bad})); o.Pass {
		t.Fatal("assinatura trocada passou")
	}
	other, err := New(mustCfg(t, nil), Options{Key: []byte("ffffffffffffffffffffffffffffffff"), Clock: time.Now, Replay: &replay{}, Posture: StaticPosture(true)})
	if err != nil {
		t.Fatal(err)
	}
	if o := other.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})); o.Pass {
		t.Fatal("desafio de outra chave passou")
	}
}

func TestWrongNonceRefused(t *testing.T) {
	e, _ := engine(t, mustCfg(t, nil), true)
	tok := strings.TrimPrefix(e.Evaluate(req("jkt:a", nil)).ResponseHeaders[HeaderChallenge], "pow ")
	// procura um nonce que NÃO resolve
	for i := 0; ; i++ {
		n := "x" + itoa(i)
		if leadingZeroBits(sha256.Sum256([]byte(tok+"~"+n))) < 18 {
			o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: tok + "~" + n}))
			if o.Pass || o.Reason != "challenge.INVALID" {
				t.Fatalf("nonce errado: %+v", o)
			}
			return
		}
	}
}

func TestMalformedHeadersNeverPass(t *testing.T) {
	e, _ := engine(t, mustCfg(t, nil), true)
	for _, v := range []string{"", "~", "v1.x.y~1", "v1..~a", "v1.AAAA.BBBB~", strings.Repeat("a", 5000), "v1.a.b~a b", "v1.a.b~" + strings.Repeat("a", 40)} {
		if o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: v})); o.Pass {
			t.Fatalf("%q passou", v)
		}
		if o := e.Evaluate(req("jkt:a", map[string]string{HeaderPass: v})); o.Pass {
			t.Fatalf("passe %q passou", v)
		}
	}
	m := req("jkt:a", nil)
	m.Headers[HeaderSolution] = []string{"a", "b"}
	if o := e.Evaluate(m); o.Pass || o.Reason != "challenge.MULTIPLE" {
		t.Fatalf("dois cabeçalhos: %+v", o)
	}
}

func TestExemptSkipsChallenge(t *testing.T) {
	e, _ := engine(t, mustCfg(t, nil), true)
	r := req("jkt:a", nil)
	r.Exempt = true
	if o := e.Evaluate(r); !o.Pass {
		t.Fatalf("aparelho provado não é desafiado: %+v", o)
	}
}

func TestReplayCacheDownDoesNotPass(t *testing.T) {
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	e, err := New(mustCfg(t, nil), Options{Key: testKey, Clock: c.now, Replay: downReplay{}, Posture: StaticPosture(true)})
	if err != nil {
		t.Fatal(err)
	}
	sol := solveFor(t, e.Evaluate(req("jkt:a", nil)))
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})); o.Pass || o.Reason != "challenge.UNAVAILABLE" {
		t.Fatalf("sem cache de repetição não passa: %+v", o)
	}
}

// Postura só aperta: passe e desafio emitidos fora do ataque não valem sob ataque.
func TestNormalArtifactsDoNotHoldUnderAttack(t *testing.T) {
	cfg := mustCfg(t, map[string]any{"when": "always", "difficultyBits": int64(12), "underAttackBits": int64(16)})
	p := &MutablePosture{}
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	e, err := New(cfg, Options{Key: testKey, Clock: c.now, Replay: &replay{}, Posture: p})
	if err != nil {
		t.Fatal(err)
	}
	ch := e.Evaluate(req("jkt:a", nil))
	sol := solveFor(t, ch)
	normalSol := solveFor(t, e.Evaluate(req("jkt:a", nil)))
	pass := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})).ResponseHeaders[HeaderPass]
	p.Set(true)
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderPass: pass})); o.Pass {
		t.Fatal("passe do modo normal valeu sob ataque")
	}
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: normalSol})); o.Pass || o.Reason != "challenge.WEAK" {
		t.Fatalf("desafio mais fácil do modo normal valeu sob ataque: %+v", o)
	}
	attack := e.Evaluate(req("jkt:a", nil))
	if !strings.Contains(attack.Body, `"difficulty":16`) {
		t.Fatalf("sob ataque a dificuldade sobe: %s", attack.Body)
	}
}

func TestConfigOnlyTightens(t *testing.T) {
	bad := []map[string]any{
		{"when": "never"},
		{"when": "sometimes"},
		{"provider": "hcaptcha"},
		{"difficultyBits": int64(8)},
		{"difficultyBits": int64(30)},
		{"difficultyBits": int64(20), "underAttackBits": int64(18)},
		{"passSeconds": int64(7200)},
		{"passSeconds": int64(600), "underAttackPassSeconds": int64(900)},
		{"provider": "turnstile"}, // sem siteKey
		{"provider": "recaptcha-v3", "recaptchaV3": map[string]any{"siteKey": "k"}}, // sem action
		{"provider": "recaptcha-v3", "recaptchaV3": map[string]any{"siteKey": "k", "action": "a", "minScore": 0.7, "underAttackMinScore": 0.5}},
		{"unknown": true},
	}
	for _, m := range bad {
		if _, err := ParseConfig(m); err == nil {
			t.Errorf("aceitou %v", m)
		}
	}
}

func TestKeyRequired(t *testing.T) {
	if _, err := New(mustCfg(t, nil), Options{Key: []byte("curta"), Clock: time.Now, Replay: &replay{}, Posture: StaticPosture(true)}); err == nil {
		t.Fatal("chave curta aceita")
	}
}

func TestPreviousKeyStillVerifies(t *testing.T) {
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	old, _ := New(mustCfg(t, nil), Options{Key: testKey, Clock: c.now, Replay: &replay{}, Posture: StaticPosture(true)})
	sol := solveFor(t, old.Evaluate(req("jkt:a", nil)))
	nk := []byte("ffffffffffffffffffffffffffffffff")
	e, _ := New(mustCfg(t, nil), Options{Key: nk, Previous: [][]byte{testKey}, Clock: c.now, Replay: &replay{}, Posture: StaticPosture(true)})
	if o := e.Evaluate(req("jkt:a", map[string]string{HeaderSolution: sol})); !o.Pass {
		t.Fatalf("chave anterior na rotação: %+v", o)
	}
}

func TestRuntimeLayerPosture(t *testing.T) {
	root := t.TempDir()
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	p := &RuntimeLayer{Root: root, Clock: c.now}
	if !p.UnderAttack() {
		t.Fatal("camada ausente: sob ataque (só aperta)")
	}
	write := func(v string) {
		dir := filepath.Join(root, "v1", "envoy", "possessio", "l7")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "paranoia"), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(root, "current"))
		if err := os.Symlink("v1", filepath.Join(root, "current")); err != nil {
			t.Fatal(err)
		}
	}
	for v, want := range map[string]bool{"0": false, "100": true, "50": true, "": true, "0\n": false, "abc": true} {
		write(v)
		c.add(2 * time.Second)
		if got := p.UnderAttack(); got != want {
			t.Errorf("%q: %v, esperado %v", v, got, want)
		}
	}
}

func mustCfg(t *testing.T, m map[string]any) Config {
	t.Helper()
	c, err := ParseConfig(m)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A postura vem da configuração (fixa) e, se houver, da camada de runtime do possessio-l7; qualquer uma das duas
// em paranoia basta (só aperta).
func TestPostureFromConfig(t *testing.T) {
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	if PostureFor(mustCfg(t, nil), c.now).UnderAttack() {
		t.Fatal("sem postura configurada: normal")
	}
	if !PostureFor(mustCfg(t, map[string]any{"posture": "paranoia"}), c.now).UnderAttack() {
		t.Fatal("postura fixa paranoia")
	}
	root := t.TempDir() // camada ausente conta como paranoia
	if !PostureFor(mustCfg(t, map[string]any{"postureRuntimeRoot": root}), c.now).UnderAttack() {
		t.Fatal("camada ausente: paranoia")
	}
	for _, bad := range []map[string]any{{"posture": "relaxed"}, {"postureRuntimeRoot": "relativo"}, {"posture": true}} {
		if _, err := ParseConfig(bad); err == nil {
			t.Errorf("aceitou %v", bad)
		}
	}
}
