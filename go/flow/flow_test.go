// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func ev(at int, origin, sess, method, path string, params ...string) Event {
	return Event{Time: t0.Add(time.Duration(at) * time.Second), Origin: origin, Session: sess, Method: method, Path: path,
		Params: params, Status: 200, FetchDest: "document", FetchSite: "same-origin"}
}

func api(e Event) Event { e.FetchDest, e.FetchSite = "", ""; return e }

func lab() LearnParams {
	return LearnParams{Window: 30 * time.Minute, Coverage: 0.98, MaxAnyOf: 2, MinSessions: 5, MinOrigins: 5, OriginFallback: true}
}

// corpus: n sessões de navegador que entram, veem o formulário e transferem.
func corpus(n int) []Event {
	var out []Event
	for i := 0; i < n; i++ {
		o, s, t := fmt.Sprintf("10.0.0.%d", i), fmt.Sprintf("s%d", i), i*100
		out = append(out,
			ev(t, o, "", "GET", "/login"),
			ev(t+1, o, s, "POST", "/login", "user", "pass"),
			ev(t+2, o, s, "GET", "/home"),
			ev(t+3, o, s, "GET", "/transfer"),
			ev(t+4, o, s, "POST", "/transfer", "to", "amount"))
	}
	return out
}

func mustLearn(t *testing.T, e []Event, p LearnParams) Model {
	t.Helper()
	m, err := Learn(e, p)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func scorer(m Model) *Scorer { return NewScorer(m, 30*time.Minute, true, 1000, 3) }

func TestStepIgnoresValuesAndIds(t *testing.T) {
	a := Step(Event{Method: "GET", Path: "/order/1234/item/9", Params: []string{"b", "a", "a"}})
	b := Step(Event{Method: "GET", Path: "/order/77/item/1", Params: []string{"a", "b"}})
	if a != b || a != "GET /order/#/item/# ?a,b" {
		t.Fatalf("step = %q, %q", a, b)
	}
	if got := Step(Event{Method: "GET", Path: "/doc/0123456789abcdef0123"}); got != "GET /doc/{hex}" {
		t.Fatalf("hex = %q", got)
	}
}

func TestAssetsStayOutOfTheGraph(t *testing.T) {
	cases := []struct {
		e    Event
		want bool
	}{
		{Event{Method: "GET", Path: "/css/main.css"}, true},
		{Event{Method: "GET", Path: "/x", FetchDest: "image"}, true},
		{Event{Method: "GET", Path: "/uploads/shell.php"}, false},
		{Event{Method: "GET", Path: "/a.js", Params: []string{"cmd"}}, false},
		{Event{Method: "POST", Path: "/a.png"}, false},
		{Event{Method: "GET", Path: "/v1.2/users"}, false},
	}
	for _, c := range cases {
		if got := IsAsset(c.e); got != c.want {
			t.Errorf("IsAsset(%s %s) = %v", c.e.Method, c.e.Path, got)
		}
	}
}

func TestActionWithoutItsPathRaisesMedium(t *testing.T) {
	s := scorer(mustLearn(t, corpus(30), lab()))
	s.Observe(ev(0, "9.9.9.9", "", "GET", "/login"))
	s.Observe(ev(1, "9.9.9.9", "x", "POST", "/login", "user", "pass"))
	sig := s.Observe(ev(2, "9.9.9.9", "x", "POST", "/transfer", "to", "amount"))
	if sig.Level != Medium || sig.Reason != ReasonMissingPrerequisite || len(sig.Need) != 1 || sig.Need[0] != "GET /transfer" {
		t.Fatalf("sig = %+v", sig)
	}
}

func TestSamePathAsLearnedIsSilent(t *testing.T) {
	s := scorer(mustLearn(t, corpus(30), lab()))
	for _, e := range corpus(31)[150:] {
		if sig := s.Observe(e); sig.Level != None {
			t.Fatalf("legítimo gerou sinal: %+v", sig)
		}
	}
}

func TestOneOriginNeverTeachesTheModel(t *testing.T) {
	e := corpus(30)
	for i := 0; i < 200; i++ { // um atacante repete o atalho 200 vezes, em 200 sessões, da mesma origem
		e = append(e, ev(5000+i, "6.6.6.6", fmt.Sprintf("a%d", i), "POST", "/admin/reset", "confirm"))
	}
	m := mustLearn(t, e, lab())
	if _, ok := m.Classes[ClassBrowser]["POST /admin/reset ?confirm"]; ok {
		t.Fatal("uma origem só ensinou um passo ao modelo")
	}
}

func TestRefusedRequestsTeachNothing(t *testing.T) {
	e := corpus(30)
	for i := 0; i < 30; i++ {
		x := ev(5000+i, fmt.Sprintf("7.0.0.%d", i), fmt.Sprintf("r%d", i), "POST", "/admin/reset", "confirm")
		x.Status = 403
		e = append(e, x)
	}
	m := mustLearn(t, e, lab())
	if _, ok := m.Classes[ClassBrowser]["POST /admin/reset ?confirm"]; ok {
		t.Fatal("pedido recusado entrou no modelo")
	}
}

func TestBookmarksWeakenTheRuleInsteadOfBreakingUsers(t *testing.T) {
	var e []Event
	for i := 0; i < 40; i++ {
		o, s, t := fmt.Sprintf("10.0.1.%d", i), fmt.Sprintf("s%d", i), i*100
		e = append(e, ev(t, o, s, "GET", "/home"))
		if i%4 != 0 { // três em cada quatro passam pelo formulário; o resto abre o favorito com o resultado
			e = append(e, ev(t+1, o, s, "GET", "/search"))
		}
		e = append(e, ev(t+2, o, s, "GET", "/search", "q"))
	}
	m := mustLearn(t, e, lab())
	r := m.Classes[ClassBrowser]["GET /search ?q"].Rule
	if r == nil || len(r.AnyOf) != 1 || r.AnyOf[0] != "GET /home" {
		t.Fatalf("regra = %+v", r)
	}
}

func TestEntryPointsGetNoRule(t *testing.T) {
	var e []Event
	for i := 0; i < 30; i++ {
		e = append(e, ev(i*10, fmt.Sprintf("10.0.2.%d", i), fmt.Sprintf("s%d", i), "POST", "/webhook", "event"))
	}
	m := mustLearn(t, e, lab())
	info, ok := m.Classes[ClassBrowser]["POST /webhook ?event"]
	if !ok || info.Rule != nil {
		t.Fatalf("info = %+v ok=%v", info, ok)
	}
}

func TestClientClassesDoNotShareGraphs(t *testing.T) {
	e := corpus(30)
	for i := 0; i < 30; i++ { // integrador: entra e consulta direto
		o, s, t := fmt.Sprintf("10.9.0.%d", i), fmt.Sprintf("i%d", i), 9000+i*10
		e = append(e, api(ev(t, o, s, "POST", "/login", "user", "pass")), api(ev(t+1, o, s, "GET", "/balance", "account")))
	}
	s := scorer(mustLearn(t, e, lab()))
	s.Observe(api(ev(0, "9.9.9.9", "x", "POST", "/login", "user", "pass")))
	if sig := s.Observe(api(ev(1, "9.9.9.9", "x", "GET", "/balance", "account"))); sig.Level != None {
		t.Fatalf("integrador no próprio caminho: %+v", sig)
	}
	sig := s.Observe(api(ev(2, "9.9.9.9", "x", "POST", "/transfer", "to", "amount")))
	if sig.Level != Medium || sig.Reason != ReasonClassMismatch {
		t.Fatalf("sig = %+v", sig)
	}
}

func TestUnknownActionIsOnlyLow(t *testing.T) {
	s := scorer(mustLearn(t, corpus(30), lab()))
	if sig := s.Observe(ev(0, "9.9.9.9", "x", "POST", "/never/seen", "a")); sig.Level != Low || sig.Reason != ReasonUnknownAction {
		t.Fatalf("sig = %+v", sig)
	}
	if sig := s.Observe(ev(1, "9.9.9.9", "x", "GET", "/never/seen")); sig.Level != None {
		t.Fatalf("leitura desconhecida é do guard: %+v", sig)
	}
}

func TestCrossSiteActionRaisesMediumEvenWithThePath(t *testing.T) {
	s := scorer(mustLearn(t, corpus(30), lab()))
	for _, e := range corpus(31)[150:154] {
		s.Observe(e)
	}
	x := ev(3004, "10.0.0.30", "s30", "POST", "/transfer", "to", "amount")
	x.FetchSite = "cross-site"
	if sig := s.Observe(x); sig.Level != Medium || sig.Reason != ReasonCrossSiteAction {
		t.Fatalf("sig = %+v", sig)
	}
}

func TestThreeDistinctStepsOffPathEscalateToHigh(t *testing.T) {
	e := corpus(30)
	for i := 0; i < 30; i++ {
		o, s, t := fmt.Sprintf("10.0.0.%d", i), fmt.Sprintf("s%d", i), i*100
		e = append(e, ev(t+5, o, s, "GET", "/profile"), ev(t+6, o, s, "POST", "/profile", "email"),
			ev(t+7, o, s, "GET", "/limits"), ev(t+8, o, s, "POST", "/limits", "daily"))
	}
	s := scorer(mustLearn(t, e, lab()))
	got := []Level{
		s.Observe(ev(0, "9.9.9.9", "x", "POST", "/transfer", "to", "amount")).Level,
		s.Observe(ev(1, "9.9.9.9", "x", "POST", "/transfer", "to", "amount")).Level, // repetir o mesmo passo não agrava
		s.Observe(ev(2, "9.9.9.9", "x", "POST", "/profile", "email")).Level,
		s.Observe(ev(3, "9.9.9.9", "x", "POST", "/limits", "daily")).Level,
	}
	want := []Level{Medium, Medium, Medium, High}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("níveis = %v, quero %v", got, want)
		}
	}
}

func TestPrerequisiteExpiresWithTheWindow(t *testing.T) {
	s := scorer(mustLearn(t, corpus(30), lab()))
	s.Observe(ev(0, "9.9.9.9", "x", "GET", "/transfer"))
	if sig := s.Observe(ev(60, "9.9.9.9", "x", "POST", "/transfer", "to", "amount")); sig.Level != None {
		t.Fatalf("dentro da janela: %+v", sig)
	}
	if sig := s.Observe(ev(60+31*60, "9.9.9.9", "x", "POST", "/transfer", "to", "amount")); sig.Level != Medium {
		t.Fatalf("fora da janela: %+v", sig)
	}
}

func TestOriginHistoryCoversExpiredSession(t *testing.T) {
	m := mustLearn(t, corpus(30), lab())
	with, without := NewScorer(m, 30*time.Minute, true, 1000, 3), NewScorer(m, 30*time.Minute, false, 1000, 3)
	for _, s := range []*Scorer{with, without} {
		s.Observe(ev(0, "9.9.9.9", "old", "GET", "/transfer"))
	}
	post := ev(5, "9.9.9.9", "new", "POST", "/transfer", "to", "amount") // sessão trocou no meio
	if sig := with.Observe(post); sig.Level != None {
		t.Fatalf("com histórico da origem: %+v", sig)
	}
	if sig := without.Observe(post); sig.Level != Medium {
		t.Fatalf("sem histórico da origem: %+v", sig)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	s := NewScorer(mustLearn(t, corpus(30), lab()), 30*time.Minute, false, 10, 3)
	for i := 0; i < 1000; i++ {
		s.Observe(ev(i, "9.9.9.9", fmt.Sprintf("k%d", i), "GET", "/transfer"))
	}
	if n := len(s.shards[0].tr.byKey); n != 10 {
		t.Fatalf("chaves lembradas = %d", n)
	}
	for i := 0; i < 1000; i++ {
		s.Observe(ev(2000+i, "9.9.9.9", "one", "GET", fmt.Sprintf("/p/x%c%c", 'a'+i%26, 'a'+i/26%26)))
	}
	if n := len(s.shards[0].tr.byKey["s:one"].Value.(*trackEntry).seen); n > 256 {
		t.Fatalf("passos por chave = %d", n)
	}
}

func TestLearnParamsAreValidated(t *testing.T) {
	bad := []LearnParams{
		{Window: 0, Coverage: 0.98, MaxAnyOf: 2, MinSessions: 5, MinOrigins: 5},
		{Window: time.Minute, Coverage: 0.5, MaxAnyOf: 2, MinSessions: 5, MinOrigins: 5},
		{Window: time.Minute, Coverage: 0.98, MaxAnyOf: 9, MinSessions: 5, MinOrigins: 5},
		{Window: time.Minute, Coverage: 0.98, MaxAnyOf: 2, MinSessions: 1, MinOrigins: 5},
		{Window: time.Minute, Coverage: 0.98, MaxAnyOf: 2, MinSessions: 5, MinOrigins: 1},
	}
	for i, p := range bad {
		if _, err := Learn(nil, p); err == nil {
			t.Errorf("caso %d aceito", i)
		}
	}
}

func TestFlaggedOriginsTeachNothing(t *testing.T) {
	e := corpus(30)
	for i := 0; i < 30; i++ { // 30 origens fazem o atalho; o WAF apontou um pedido de cada uma, depois do atalho
		o, s := fmt.Sprintf("8.0.0.%d", i), fmt.Sprintf("a%d", i)
		e = append(e, ev(5000+i*10, o, s, "POST", "/admin/reset", "confirm"))
		x := ev(5001+i*10, o, s, "GET", "/search", "q")
		x.Flagged = true
		e = append(e, x)
	}
	for i := 0; i < 30; i++ { // outras 30 varrem diretórios e também fazem o atalho
		o, s := fmt.Sprintf("8.0.1.%d", i), fmt.Sprintf("b%d", i)
		for j := 0; j < 10; j++ {
			x := ev(9000+i*20+j, o, s, "GET", fmt.Sprintf("/probe%c", 'a'+j))
			x.Status = 404
			e = append(e, x)
		}
		e = append(e, ev(9000+i*20+11, o, s, "POST", "/admin/reset", "confirm"))
	}
	p := lab()
	p.TaintNotFound = 10
	m := mustLearn(t, e, p)
	if _, ok := m.Classes[ClassBrowser]["POST /admin/reset ?confirm"]; ok {
		t.Fatal("origem apontada ensinou um passo ao modelo")
	}
	if _, ok := m.Classes[ClassBrowser]["POST /transfer ?amount,to"]; !ok {
		t.Fatal("origens limpas deixaram de ensinar")
	}
	p.TaintNotFound = 0
	p.MinSessions, p.MinOrigins = 25, 25
	if _, ok := mustLearn(t, e, p).Classes[ClassBrowser]["POST /admin/reset ?confirm"]; !ok {
		t.Fatal("com a marcação por 404 desligada, as 30 origens de varredura deveriam ensinar")
	}
}

func TestParseModelRoundTripAndRejectsGarbage(t *testing.T) {
	m := mustLearn(t, corpus(30), lab())
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseModel(string(b))
	if err != nil {
		t.Fatal(err)
	}
	want := m.Classes[ClassBrowser]["POST /transfer ?amount,to"]
	have := got.Classes[ClassBrowser]["POST /transfer ?amount,to"]
	if have.Rule == nil || have.Rule.AnyOf[0] != want.Rule.AnyOf[0] || have.Sessions != want.Sessions || have.Origins != want.Origins {
		t.Fatalf("modelo relido = %+v", have)
	}
	for _, bad := range []string{``, `[]`, `{"version":3,"classes":{}}`, `{"version":1}`, `{"version":1,"classes":{"browser":{"GET /":{"rule":{"any_of":[]}}}}}`,
		`{"version":1,"classes":{"browser":{"GET /":{"rule":{"any_of":[1]}}}}}`, `{"version":1,"classes":{"a":{},"a":{}}}`} {
		if _, err := ParseModel(bad); err == nil {
			t.Errorf("aceitou %q", bad)
		}
	}
}

// Contagem do modelo fora da faixa (negativa ou acima de 32 bits) recusa o arquivo inteiro: nada é truncado.
func TestModelCountsOutOfRangeAreRefused(t *testing.T) {
	for _, n := range []string{"-1", "4294967296", "9223372036854775807"} {
		for _, field := range []string{"sessions", "origins", "cross_site"} {
			text := `{"version":1,"classes":{"c":{"GET /a":{"` + field + `":` + n + `}}}}`
			if _, err := ParseModel(text); err == nil {
				t.Errorf("%s = %s foi aceito", field, n)
			}
		}
	}
	if m, err := ParseModel(`{"version":1,"classes":{"c":{"GET /a":{"sessions":3,"origins":2}}}}`); err != nil || m.Classes["c"]["GET /a"].Sessions != 3 {
		t.Errorf("contagem válida recusada: %v", err)
	}
}
