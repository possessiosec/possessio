// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

type memLog struct{ records []DecisionRecord }

func (m *memLog) Record(r DecisionRecord) { m.records = append(m.records, r) }

func lines(b *bytes.Buffer) []string { return strings.Split(strings.TrimSpace(b.String()), "\n") }

func TestDecisionLogChainsAndDetectsTampering(t *testing.T) {
	var buf bytes.Buffer
	l := NewJSONDecisionLog(&buf, 16, "genesis")
	at := time.Unix(1_800_000_000, 0)
	l.Record(DecisionRecord{At: at, RID: "r1", Route: "pix", Mode: "enforce", Decision: "deny", Status: 403, Reason: "device.NO_SUBJECT", JKT: "k"})
	l.Record(DecisionRecord{At: at, RID: "r2", Route: "pix", Mode: "enforce", Decision: "allow", Status: 200})
	l.Record(DecisionRecord{At: at, RID: "r3", Route: "default", Mode: "enforce", Decision: "deny", Status: 401, Reason: "proof.MISSING"})
	l.Close()
	ls := lines(&buf)
	if len(ls) != 3 {
		t.Fatalf("3 linhas, li %d: %q", len(ls), buf.String())
	}
	if n := VerifyChain("genesis", ls); n != 0 {
		t.Fatalf("cadeia íntegra quebrada na linha %d", n)
	}
	if !strings.Contains(ls[0], `"reason":"device.NO_SUBJECT"`) || !strings.Contains(ls[0], `"seq":1`) {
		t.Fatalf("linha sem os campos: %s", ls[0])
	}
	forged := append([]string{}, ls...)
	forged[1] = strings.Replace(forged[1], `"decision":"allow"`, `"decision":"deny"`, 1)
	if n := VerifyChain("genesis", forged); n != 2 {
		t.Fatalf("linha trocada deveria quebrar na 2, quebrou na %d", n)
	}
	if n := VerifyChain("genesis", []string{ls[0], ls[2]}); n != 2 {
		t.Fatalf("linha apagada deveria quebrar na 2, quebrou na %d", n)
	}
	if n := VerifyChain("outro", ls); n != 1 {
		t.Fatalf("genesis errado deveria quebrar na 1, quebrou na %d", n)
	}
}

func TestDecisionLogNeverCarriesTokenProofOrSub(t *testing.T) {
	cfgText := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[]}`
	cfg, err := ParseConfig(cfgText, time.Unix(1_800_000_000, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &memLog{}
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	g := NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{}, Options{Audit: m})
	g.Check(&CheckRequest{RequestID: "r", Method: "GET", RawPath: "/v1/x?secret=1", Headers: map[string][]string{
		"authorization": {"Bearer eyJ.eyJzdWIiOiJ1c2VyLTEifQ.x"}, "dpop": {"eyJ.proof.sig"}}})
	if len(m.records) != 1 {
		t.Fatalf("uma decisão, um registro: %d", len(m.records))
	}
	r := m.records[0]
	if r.Decision != "deny" || r.Status != 401 || r.Route != "default" || r.ConfigHash == "" {
		t.Fatalf("registro incompleto: %+v", r)
	}
	var buf bytes.Buffer
	l := NewJSONDecisionLog(&buf, 4, cfg.Hash)
	l.Record(r)
	l.Close()
	for _, bad := range []string{"eyJ", "secret", "user-1"} {
		if strings.Contains(buf.String(), bad) {
			t.Fatalf("log com %q: %s", bad, buf.String())
		}
	}
}

func TestDecisionLogCountsDropsInsteadOfBlocking(t *testing.T) {
	l := &JSONDecisionLog{ch: make(chan logItem), done: make(chan struct{})} // fila sem espaço e sem leitor
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			l.Record(DecisionRecord{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Record bloqueou com a fila cheia")
	}
	if l.dropped.Load() != 100 {
		t.Fatalf("100 descartes contados, li %d", l.dropped.Load())
	}
}

type slowRegistry struct {
	MemoryRegistry
	release chan struct{}
}

func (s *slowRegistry) Observe(Observation) { <-s.release }

func TestObservationIsOffTheRequestPath(t *testing.T) {
	s := &slowRegistry{release: make(chan struct{})}
	defer close(s.release)
	o := NewObserver(s, 2)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			o.Offer(Observation{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cadastro lento travou a requisição (R4)")
	}
	if o.Dropped.Load() == 0 {
		t.Fatal("fila cheia deveria descartar e contar")
	}
}

func TestNormalizePathRefusesEquivalentSpellings(t *testing.T) {
	for _, p := range []string{"/pix/%74ransfer", "/pix/transfer%2F", "/pix/%7e", "/pix/%", "/pix/%4", "/pix/%G1", "/pix/%2e%2e/admin"} {
		if _, ok := NormalizePath(p); ok {
			t.Errorf("%s deveria ser recusado", p)
		}
	}
	for _, p := range []string{"/pix/transfer", "/pix/a%20b", "/pix/%C3%A9", "/PIX/Transfer/"} {
		if _, ok := NormalizePath(p); !ok {
			t.Errorf("%s deveria passar", p)
		}
	}
	r := &Route{Match: "/pix/transfer"}
	for _, p := range []string{"/pix/transfer", "/PIX/transfer", "/pix/transfer/", "/Pix/Transfer/"} {
		if !r.matches(p, "POST") {
			t.Errorf("%s deveria casar a rota exata", p)
		}
	}
	if r.matches("/pix/transfers", "POST") {
		t.Error("/pix/transfers não é /pix/transfer")
	}
}

// Achado do fuzz de go/audit: linha que termina em `,"hash":"}` derrubava o VerifyChain do gate com pânico.
func TestVerifyChainRefusesOverlappingHashSuffix(t *testing.T) {
	if n := VerifyChain("g", []string{`{"v":1,"prev":"g","hash":"}`}); n != 1 {
		t.Fatalf("linha malformada deveria quebrar na 1, veio %d", n)
	}
}

// S-0064 (BK-CA04): a linha de decisão diz o alg do proof, para medir quando a frota deixou o ES256. Sem proof, o
// campo não aparece e as linhas antigas não mudam.
func TestDecisionLogCarriesProofAlg(t *testing.T) {
	var buf bytes.Buffer
	l := NewJSONDecisionLog(&buf, 16, "genesis")
	at := time.Unix(1_800_000_000, 0)
	l.Record(DecisionRecord{At: at, RID: "r1", Route: "pix", Mode: "enforce", Decision: "allow", Status: 200, JKT: "k", ProofAlg: "ES384"})
	l.Record(DecisionRecord{At: at, RID: "r2", Route: "pix", Mode: "enforce", Decision: "deny", Status: 401, Reason: "proof.MISSING"})
	l.Close()
	ls := lines(&buf)
	if !strings.Contains(ls[0], `"jkt":"k","dpop_alg":"ES384"`) {
		t.Fatalf("linha sem dpop_alg: %s", ls[0])
	}
	if strings.Contains(ls[1], "dpop_alg") {
		t.Fatalf("linha sem proof com dpop_alg: %s", ls[1])
	}
	if n := VerifyChain("genesis", ls); n != 0 {
		t.Fatalf("cadeia quebrada na linha %d", n)
	}
}
