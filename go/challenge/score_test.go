// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package challenge

import (
	"strings"
	"testing"
	"time"
)

const chromeUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

func scorer(t *testing.T, m map[string]any, c *clock) *Scorer {
	t.Helper()
	cfg, err := ParseScoreConfig(m)
	if err != nil {
		t.Fatal(err)
	}
	return NewScorer(cfg, c.now)
}

func newClock() *clock { return &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)} }

func TestScoreDefaultIsMonitorWithNoLists(t *testing.T) {
	cfg, err := ParseScoreConfig(nil)
	if err != nil || cfg.Mode != "monitor" {
		t.Fatalf("padrão observa: %+v %v", cfg, err)
	}
	s := NewScorer(cfg, newClock().now)
	if r := s.Score(Signals{Subject: "jkt:a", RemoteIP: "203.0.113.1"}); r.Points != 0 || r.Enforce {
		t.Fatalf("%+v", r)
	}
}

func TestBrowserUserAgentWithoutALPN(t *testing.T) {
	s := scorer(t, map[string]any{"mode": "enforce"}, newClock())
	r := s.Score(Signals{Subject: "jkt:a", UserAgent: chromeUA, TLSFingerprint: "ja4:t13d1715h2_5b57614c22b0_3d5424432f57"})
	if r.Points != 0 {
		t.Fatalf("navegador com h2: %+v", r)
	}
	r = s.Score(Signals{Subject: "jkt:b", UserAgent: chromeUA, TLSFingerprint: "ja4:t13d311100_e8f1e7e78f70_d41ae481755e"})
	if r.Points != 30 || !has(r.Reasons, "tls.UA_MISMATCH") {
		t.Fatalf("diz ser navegador sem ALPN: %+v", r)
	}
	r = s.Score(Signals{Subject: "jkt:c", UserAgent: "okhttp/4.12", TLSFingerprint: "ja4:t13d311100_e8f1e7e78f70_d41ae481755e"})
	if r.Points != 0 {
		t.Fatalf("cliente que não diz ser navegador não é penalizado por isso: %+v", r)
	}
}

func TestFingerprintAndAddressLists(t *testing.T) {
	m := map[string]any{"mode": "enforce",
		"tls":       map[string]any{"suspicious": []any{"ja3:e7d705a3286e19ea42f587b344ee6865", "ja4:t13d1516h2_8daaf6152771"}, "points": int64(40)},
		"addresses": []any{map[string]any{"name": "datacenter", "cidrs": []any{"198.51.100.0/24", "2001:db8::/32"}, "points": int64(20)}},
	}
	s := scorer(t, m, newClock())
	r := s.Score(Signals{Subject: "jkt:a", TLSFingerprint: "ja4:t13d1516h2_8daaf6152771_b186095e22b6", RemoteIP: "198.51.100.7"})
	if r.Points != 60 || !has(r.Reasons, "tls.LISTED") || !has(r.Reasons, "address.datacenter") {
		t.Fatalf("%+v", r)
	}
	if r := s.Score(Signals{Subject: "jkt:b", TLSFingerprint: "ja3:e7d705a3286e19ea42f587b344ee6865", RemoteIP: "2001:db8::5"}); r.Points != 60 {
		t.Fatalf("ja3 exato e IPv6: %+v", r)
	}
	if r := s.Score(Signals{Subject: "jkt:c", RemoteIP: "não é ip"}); r.Points != 0 {
		t.Fatalf("%+v", r)
	}
}

// BK-CH51: ExtraBitsNoRhythm conta tudo menos o ritmo.
func TestExtraBitsWithoutRhythm(t *testing.T) {
	c := newClock()
	s := scorer(t, map[string]any{"mode": "enforce", "threshold": int64(30),
		"rhythm":    map[string]any{"maxPerSecond": int64(5), "points": int64(100)},
		"addresses": []any{map[string]any{"name": "datacenter", "cidrs": []any{"198.51.100.0/24"}, "points": int64(80)}},
	}, c)
	var r Risk
	for i := 0; i < 6; i++ {
		r = s.Score(Signals{Subject: "ip:burst", RemoteIP: "203.0.113.9"})
	}
	if !r.Enforce || r.ExtraBits == 0 || r.ExtraBitsNoRhythm != 0 {
		t.Fatalf("rajada só de ritmo: %+v", r)
	}
	for i := 0; i < 6; i++ {
		r = s.Score(Signals{Subject: "ip:dc", RemoteIP: "198.51.100.7"})
	}
	if !r.Enforce || r.ExtraBitsNoRhythm == 0 || r.ExtraBitsNoRhythm > r.ExtraBits {
		t.Fatalf("rajada de endereço listado: %+v", r)
	}
}

func TestRhythm(t *testing.T) {
	c := newClock()
	s := scorer(t, map[string]any{"mode": "enforce", "rhythm": map[string]any{"maxPerSecond": int64(5), "points": int64(30), "regularPoints": int64(20)}}, c)
	var r Risk
	for i := 0; i < 6; i++ {
		r = s.Score(Signals{Subject: "jkt:fast"})
		c.add(100 * time.Millisecond)
	}
	if !has(r.Reasons, "rhythm.RATE") {
		t.Fatalf("6 pedidos em 600 ms com teto 5/s: %+v", r)
	}
	// metrônomo: exatamente a cada 2 s
	for i := 0; i < 10; i++ {
		r = s.Score(Signals{Subject: "jkt:metro"})
		c.add(2 * time.Second)
	}
	if !has(r.Reasons, "rhythm.REGULAR") || has(r.Reasons, "rhythm.RATE") {
		t.Fatalf("intervalos idênticos: %+v", r)
	}
	// humano: intervalos irregulares
	for _, d := range []int{900, 4200, 1300, 7000, 2100, 650, 3300, 5100, 1800, 2500} {
		r = s.Score(Signals{Subject: "jkt:human"})
		c.add(time.Duration(d) * time.Millisecond)
	}
	if r.Points != 0 {
		t.Fatalf("ritmo humano: %+v", r)
	}
}

func TestRhythmMemoryIsBounded(t *testing.T) {
	c := newClock()
	s := scorer(t, map[string]any{"rhythm": map[string]any{"maxSubjects": int64(100)}}, c)
	for i := 0; i < 1000; i++ {
		s.Score(Signals{Subject: "jkt:" + itoa(i)})
	}
	if n := s.subjects(); n > 100 {
		t.Fatalf("%d sujeitos guardados, teto 100", n)
	}
}

func TestEnforceAndExtraBits(t *testing.T) {
	m := map[string]any{"mode": "enforce", "threshold": int64(50),
		"tls": map[string]any{"suspicious": []any{"ja3:aa"}, "points": int64(80)}}
	s := scorer(t, m, newClock())
	r := s.Score(Signals{Subject: "jkt:a", TLSFingerprint: "ja3:aa"})
	if !r.Enforce || r.ExtraBits != 2 {
		t.Fatalf("80 pontos com limiar 50: desafio com +2 bits: %+v", r)
	}
	m["mode"] = "monitor"
	s = scorer(t, m, newClock())
	if r := s.Score(Signals{Subject: "jkt:a", TLSFingerprint: "ja3:aa"}); r.Enforce || r.ExtraBits != 0 || r.Points != 80 {
		t.Fatalf("em monitor só registra: %+v", r)
	}
}

func TestBehaviorIsOnlyObserved(t *testing.T) {
	s := scorer(t, map[string]any{"mode": "enforce"}, newClock())
	r := s.Score(Signals{Subject: "jkt:a", Behavior: "v=1;score=0.12;source=bot-signal"})
	if r.Points != 0 || r.Behavior == nil || *r.Behavior != 0.12 || r.BehaviorSource != "bot-signal" {
		t.Fatalf("nota do navegador só é registrada: %+v", r)
	}
	for _, bad := range []string{"score=0.5", "v=1;score=2", "v=1;score=abc", "v=2;score=0.1", strings.Repeat("a", 300), "v=1;score=0.5;source=" + strings.Repeat("x", 40)} {
		if r := s.Score(Signals{Subject: "jkt:a", Behavior: bad}); r.Behavior != nil || !has(r.Reasons, "behavior.MALFORMED") {
			t.Errorf("%q: %+v", bad, r)
		}
	}
}

func TestScoreConfigRefusals(t *testing.T) {
	for _, m := range []map[string]any{
		{"mode": "block"},
		{"threshold": int64(0)},
		{"tls": map[string]any{"suspicious": []any{"md5:x"}}},
		{"tls": map[string]any{"points": int64(500)}},
		{"addresses": []any{map[string]any{"name": "x", "cidrs": []any{"nope"}, "points": int64(10)}}},
		{"addresses": []any{map[string]any{"cidrs": []any{"10.0.0.0/8"}, "points": int64(10)}}},
		{"rhythm": map[string]any{"maxPerSecond": int64(0)}},
		{"extra": true},
	} {
		if _, err := ParseScoreConfig(m); err == nil {
			t.Errorf("aceitou %v", m)
		}
	}
}

// A pontuação aplica o desafio a um cliente só, mesmo fora do ataque, e sobe a dificuldade.
func TestEngineHonoursRisk(t *testing.T) {
	e, _ := engine(t, mustCfg(t, map[string]any{"difficultyBits": int64(12), "underAttackBits": int64(14)}), false)
	r := req("jkt:a", nil)
	if o := e.Evaluate(r); !o.Pass {
		t.Fatal("sem risco e fora do ataque: passa")
	}
	r.Risk = Risk{Enforce: true, ExtraBits: 2}
	o := e.Evaluate(r)
	if o.Pass || !strings.Contains(o.Body, `"difficulty":14`) {
		t.Fatalf("risco alto fora do ataque: desafio com 12+2 bits: %+v", o)
	}
	sol := solveFor(t, o)
	r2 := req("jkt:a", map[string]string{HeaderSolution: sol})
	r2.Risk = r.Risk
	o2 := e.Evaluate(r2)
	if !o2.Pass {
		t.Fatalf("%+v", o2)
	}
	r3 := req("jkt:a", map[string]string{HeaderPass: o2.ResponseHeaders[HeaderPass]})
	r3.Risk = Risk{Enforce: true, ExtraBits: 6}
	if o := e.Evaluate(r3); o.Pass {
		t.Fatal("passe pago com 14 bits não cobre risco que pede 18 (folga de 2)")
	}
	// solução mais fraca que o risco atual pede (menos a folga) é recusada
	weak := e.issueNativeAt("jkt:b", false, 0, "challenge.REQUIRED")
	s := solveFor(t, weak)
	r4 := req("jkt:b", map[string]string{HeaderSolution: s})
	r4.Risk = Risk{Enforce: true, ExtraBits: 4}
	if o := e.Evaluate(r4); o.Pass || o.Reason != "challenge.WEAK" {
		t.Fatalf("%+v", o)
	}
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
