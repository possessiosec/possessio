// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"
)

// big é um corpus com amostra suficiente para julgar transições (120 sessões).
func bigModel(t *testing.T) Model { return mustLearn(t, corpus(120), lab()) }

func at(ms int, origin, sess, method, path string, params ...string) Event {
	e := ev(0, origin, sess, method, path, params...)
	e.Time = t0.Add(time.Duration(ms) * time.Millisecond)
	return e
}

func hasReason(sig Signal, r string) bool {
	if sig.Reason == r {
		return true
	}
	for _, x := range sig.Also {
		if x == r {
			return true
		}
	}
	return false
}

// FT-27 (BK-F43): o aprendizado grava transições, intervalo mínimo plausível e repetição, e é determinístico.
func TestLearnRecordsTransitionsDeterministically(t *testing.T) {
	m := bigModel(t)
	home := m.Classes[ClassBrowser]["GET /home"]
	e, ok := home.Next["GET /transfer"]
	if !ok || e.Count != 120 || e.FastMs != 1000 {
		t.Fatalf("transição home -> transfer = %+v (%v)", e, ok)
	}
	if home.MaxRepeat != 1 || m.MinSupport != 5 || m.Version != ModelVersion {
		t.Fatalf("max_repeat=%d min_support=%d version=%d", home.MaxRepeat, m.MinSupport, m.Version)
	}
	a, _ := json.Marshal(m)
	b, _ := json.Marshal(bigModel(t))
	if string(a) != string(b) {
		t.Fatal("mesmos eventos e parâmetros deram modelos diferentes")
	}
}

// FT-28 (BK-F43, ST-706): transição vista em uma sessão só não entra no modelo (o modelo não guarda o caminho de uma pessoa).
func TestSingleSessionTransitionStaysOut(t *testing.T) {
	e := corpus(120)
	e = append(e, ev(20000, "10.9.9.9", "s0", "GET", "/home"), ev(20001, "10.9.9.9", "s0", "GET", "/login"))
	m := mustLearn(t, e, lab())
	if _, ok := m.Classes[ClassBrowser]["GET /home"].Next["GET /login"]; ok {
		t.Fatal("transição de uma sessão só entrou no modelo")
	}
}

// FT-29 (BK-F44): sessão no caminho aprendido não gera sinal do grafo; transição nunca vista gera low.
func TestRareTransitionIsLow(t *testing.T) {
	s := scorer(bigModel(t))
	for i, st := range [][]string{{"GET", "/login"}, {"POST", "/login", "user", "pass"}, {"GET", "/home"}, {"GET", "/transfer"}} {
		if sig := s.Observe(at(i*2000, "1.1.1.1", "x", st[0], st[1], st[2:]...)); sig.Level != None {
			t.Fatalf("caminho aprendido deu sinal: %+v", sig)
		}
	}
	s = scorer(bigModel(t))
	s.Observe(at(0, "1.1.1.2", "y", "POST", "/login", "user", "pass"))
	s.Observe(at(2000, "1.1.1.2", "y", "GET", "/home"))
	sig := s.Observe(at(4000, "1.1.1.2", "y", "GET", "/login"))
	if sig.Level != Low || sig.Reason != ReasonRareTransition {
		t.Fatalf("home -> login: %+v", sig)
	}
}

// FT-30 (BK-F45, ST-701): passo que segue um dos anteriores, e não o último, é aba paralela: incerto, sem transição rara.
func TestParallelTabIsUncertainNotRare(t *testing.T) {
	s := scorer(bigModel(t))
	s.Observe(at(0, "1.1.1.3", "z", "GET", "/home"))
	s.Observe(at(2000, "1.1.1.3", "z", "POST", "/login", "user", "pass"))
	sig := s.Observe(at(4000, "1.1.1.3", "z", "GET", "/transfer"))
	if !sig.Uncertain || hasReason(sig, ReasonRareTransition) {
		t.Fatalf("aba paralela: %+v", sig)
	}
}

// FT-31 (BK-F46, ST-700): intervalo abaixo da metade do mais curto plausível gera low flow.too_fast; no ritmo aprendido, nada.
func TestTooFastIsLow(t *testing.T) {
	s := scorer(bigModel(t))
	s.Observe(at(0, "1.1.1.4", "w", "GET", "/home"))
	sig := s.Observe(at(400, "1.1.1.4", "w", "GET", "/transfer"))
	if sig.Level != Low || sig.Reason != ReasonTooFast {
		t.Fatalf("400 ms com mínimo de 1000: %+v", sig)
	}
	s.Observe(at(10000, "1.1.1.5", "v", "GET", "/home"))
	if sig := s.Observe(at(10600, "1.1.1.5", "v", "GET", "/transfer")); sig.Level != None {
		t.Fatalf("600 ms com mínimo de 1000: %+v", sig)
	}
}

// FT-32 (BK-F47): repetição muito acima da aprendida gera medium; a repetição sozinha não chega a high.
func TestExcessiveRepeatIsMedium(t *testing.T) {
	s := scorer(bigModel(t))
	s.Observe(at(0, "1.1.1.6", "r", "GET", "/home"))
	s.Observe(at(2000, "1.1.1.6", "r", "GET", "/transfer"))
	var sig Signal
	for i := 0; i < 6; i++ {
		sig = s.Observe(at(4000+i*2000, "1.1.1.6", "r", "POST", "/transfer", "to", "amount"))
		if i < 5 && hasReason(sig, ReasonExcessiveRepeat) {
			t.Fatalf("repetição %d já marcada: %+v", i+1, sig)
		}
	}
	if sig.Level != Medium || sig.Reason != ReasonExcessiveRepeat {
		t.Fatalf("6ª repetição com máximo aprendido 1: %+v", sig)
	}
}

// FT-33 (BK-F48): sem sessão (só a origem), o grafo não diz nada: atrás de um NAT a origem mistura pessoas.
func TestGraphNeedsASession(t *testing.T) {
	s := scorer(bigModel(t))
	s.Observe(at(0, "1.1.1.7", "", "GET", "/home"))
	if sig := s.Observe(at(100, "1.1.1.7", "", "GET", "/transfer")); hasReason(sig, ReasonTooFast) || sig.Uncertain {
		t.Fatalf("sem sessão: %+v", sig)
	}
}

// FT-34 (BK-F44): amostra pequena no modelo é desconhecido, nunca ataque.
func TestSmallSampleSaysNothing(t *testing.T) {
	s := scorer(mustLearn(t, corpus(30), lab()))
	s.Observe(at(0, "1.1.1.8", "q", "POST", "/login", "user", "pass"))
	s.Observe(at(2000, "1.1.1.8", "q", "GET", "/home"))
	if sig := s.Observe(at(4000, "1.1.1.8", "q", "GET", "/login")); sig.Level != None {
		t.Fatalf("30 saídas não bastam para julgar: %+v", sig)
	}
}

// FT-35 (BK-F52): modelo da versão 1 continua válido; a versão 2 relida é igual; transição malformada recusa o arquivo.
func TestParseModelV2(t *testing.T) {
	m := bigModel(t)
	b, _ := json.Marshal(m)
	got, err := ParseModel(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Classes, m.Classes) || got.MinSupport != m.MinSupport || got.Version != ModelVersion {
		t.Fatal("modelo da versão 2 relido diferente")
	}
	if _, err := ParseModel(`{"version":1,"classes":{"browser":{"GET /a":{"sessions":3,"origins":2}}}}`); err != nil {
		t.Fatalf("versão 1 recusada: %v", err)
	}
	for _, bad := range []string{
		`{"version":2,"classes":{"c":{"GET /a":{"next":{"GET /b":{"count":0}}}}}}`,
		`{"version":2,"classes":{"c":{"GET /a":{"next":{"GET /b":{"count":-1}}}}}}`,
		`{"version":2,"classes":{"c":{"GET /a":{"next":{"GET /b":{"count":1,"fast_ms":4294967296}}}}}}`,
		`{"version":2,"classes":{"c":{"GET /a":{"next":[]}}}}`,
		`{"version":2,"classes":{"c":{"GET /a":{"max_repeat":-2}}}}`,
		`{"version":2,"min_support":-1,"classes":{}}`,
	} {
		if _, err := ParseModel(bad); err == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
}

func newKey(t *testing.T) (*ecdsa.PrivateKey, string, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := KeyID(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, id, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// FT-36 (BK-F50, ST-703, ST-704, ST-705): aprovação assinada vale só para os mesmos bytes, só com chave confiável, e conta pessoas distintas.
func TestApprovalBindsBytesAndPeople(t *testing.T) {
	model := []byte(`{"version":2,"classes":{}}`)
	k1, id1, pem1 := newKey(t)
	k2, id2, pem2 := newKey(t)
	trusted, err := ParseApprovers(append(pem1, pem2...))
	if err != nil || len(trusted) != 2 {
		t.Fatalf("chaves: %v %d", err, len(trusted))
	}
	prev := Digest([]byte("modelo anterior"))
	a, err := Approve(model, prev, nil, id1, k1)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseApproval(string(a.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	if who, err := back.Verify(model, trusted, 1); err != nil || len(who) != 1 || back.Previous != prev {
		t.Fatalf("aprovação válida recusada: %v %v", who, err)
	}
	if _, err := back.Verify(append(model, ' '), trusted, 1); err == nil {
		t.Fatal("aprovação valeu para outros bytes")
	}
	if _, err := back.Verify(model, map[string]*ecdsa.PublicKey{id2: &k2.PublicKey}, 1); err == nil {
		t.Fatal("aprovação valeu sem chave confiável")
	}
	again, _ := Approve(model, prev, back, id1, k1)
	if _, err := again.Verify(model, trusted, 2); err == nil {
		t.Fatal("a mesma pessoa assinando duas vezes contou como duas")
	}
	two, _ := Approve(model, prev, back, id2, k2)
	if who, err := two.Verify(model, trusted, 2); err != nil || len(who) != 2 {
		t.Fatalf("duas pessoas: %v %v", who, err)
	}
	if _, err := Approve(model, "", back, id2, k2); err == nil {
		t.Fatal("segunda assinatura com outro anterior foi aceita")
	}
	forged := *back
	forged.Previous = Digest([]byte("outro"))
	if _, err := forged.Verify(model, trusted, 1); err == nil {
		t.Fatal("trocar o anterior não invalidou a assinatura")
	}
	for _, bad := range []string{``, `{}`, `{"format":"x","model_sha256":"` + Digest(model) + `","signatures":[{"kid":"a","role":"human","value":"b"}]}`,
		`{"format":"possessio-flow-approval/1","model_sha256":"abc","signatures":[{"kid":"a","role":"human","value":"b"}]}`,
		`{"format":"possessio-flow-approval/1","model_sha256":"` + Digest(model) + `","signatures":[]}`} {
		if _, err := ParseApproval(bad); err == nil {
			t.Errorf("aceitou %q", bad)
		}
	}
	if _, err := ParseApprovers([]byte("lixo")); err == nil {
		t.Error("aceitou chaves sem PEM")
	}
}

// FT-37 (BK-F51, ST-702): a diferença entre modelos mostra passo novo, regra mudada e transição nova, em ordem estável.
func TestDiffShowsDrift(t *testing.T) {
	old := bigModel(t)
	e := corpus(120)
	for i := 0; i < 120; i++ {
		o, s := fmt.Sprintf("10.1.0.%d", i), fmt.Sprintf("n%d", i)
		e = append(e, ev(30000+i*100, o, s, "GET", "/home"), ev(30001+i*100, o, s, "GET", "/pix"),
			ev(30002+i*100, o, s, "POST", "/pix", "key", "amount"))
	}
	neu := mustLearn(t, e, lab())
	d := Diff(old, neu)
	want := map[string]bool{"step_added GET /pix": false, "step_added POST /pix ?amount,key": false, "transition_added GET /home": false}
	for _, c := range d {
		if _, ok := want[c.Kind+" "+c.Step]; ok {
			want[c.Kind+" "+c.Step] = true
		}
	}
	for k, ok := range want {
		if !ok {
			t.Errorf("faltou %s em %+v", k, d)
		}
	}
	if !reflect.DeepEqual(d, Diff(old, neu)) || len(Diff(old, old)) != 0 {
		t.Fatal("diferença instável ou não vazia para o mesmo modelo")
	}
}

// FT-38 (BK-F49, ST-707): avaliação concorrente (rodar com -race) e teto de memória com o histórico dividido em faixas.
func TestConcurrentObserveIsBounded(t *testing.T) {
	s := NewScorer(bigModel(t), 30*time.Minute, true, 4096, 3)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				sess := fmt.Sprintf("g%d-%d", g, i)
				s.Observe(at(i*10, fmt.Sprintf("10.%d.%d.1", g, i%200), sess, "GET", "/home"))
				s.Observe(at(i*10+5, fmt.Sprintf("10.%d.%d.1", g, i%200), sess, "GET", "/transfer"))
			}
		}(g)
	}
	wg.Wait()
	if n := len(s.Keys()); n > 4096 {
		t.Fatalf("chaves lembradas = %d, teto 4096", n)
	}
}
