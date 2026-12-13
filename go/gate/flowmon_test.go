// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/flow"
	"possessiosec.com/possessio/go/server"
)

const monitorFlow = `,"flow":{"mode":"monitor","model":"/m","sessionCookie":"SESSION"}`

var flowT0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func flowConfig(t *testing.T, extra string) *Config {
	t.Helper()
	text := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
	"defaultOrigin":"https://app.example.com","routes":[{"id":"legacy","match":"/**","backend":"legacy","mode":"off","owner":"lab",
	"setAt":"2026-01-01T00:00:00Z","expiresAt":"2026-01-20T00:00:00Z"}]` + extra + `}`
	c, err := ParseConfig(text, flowT0, nil)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return c
}

func flowGate(t *testing.T, cfg *Config, model *flow.Model, audit DecisionLog) *Gate {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return flowT0 }
	return NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{Kid: "t", Priv: priv},
		Options{FlowModel: model, Audit: audit})
}

// modelo aprendido de 30 sessões de navegador: ver o formulário e só então enviar.
func flowModel(t *testing.T) *flow.Model {
	t.Helper()
	var ev []flow.Event
	for i := 0; i < 30; i++ {
		o, s, at := fmt.Sprintf("10.0.0.%d", i), fmt.Sprintf("s%d", i), flowT0.Add(time.Duration(i)*time.Minute)
		ev = append(ev,
			flow.Event{Time: at, Origin: o, Session: s, Method: "GET", Path: "/perfil/trocar", Status: 200, FetchDest: "document"},
			flow.Event{Time: at.Add(time.Second), Origin: o, Session: s, Method: "GET", Path: "/perfil/trocar", Params: []string{"new", "confirm"}, Status: 200, FetchDest: "document"})
	}
	m, err := flow.Learn(ev, flow.LearnParams{Window: 30 * time.Minute, Coverage: 0.98, MaxAnyOf: 2, MinSessions: 5, MinOrigins: 5, OriginFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	return &m
}

func flowReq(path string) *CheckRequest {
	return &CheckRequest{RequestID: "r", Method: "GET", RawPath: path, Authority: "app.example.com", Headers: map[string][]string{
		"sec-fetch-dest": {"document"}, "sec-fetch-site": {"same-origin"}, "x-forwarded-for": {"198.51.100.7, 203.0.113.9"},
		"cookie": {"theme=dark; SESSION=segredo-da-sessao"}}}
}

func TestFlowConfigDefaultsToOff(t *testing.T) {
	if c := flowConfig(t, ""); c.Flow.Mode != "off" {
		t.Fatalf("mode = %q", c.Flow.Mode)
	}
}

func TestFlowConfigMonitorNeedsModelAndRefusesEnforce(t *testing.T) {
	c := flowConfig(t, `,"flow":{"mode":"monitor","model":"/etc/possessio/flow.json","sessionCookie":"SESSION"}`)
	if c.Flow.Mode != "monitor" || c.Flow.Model != "/etc/possessio/flow.json" || c.Flow.SessionCookie != "SESSION" || c.Flow.Window != 30*time.Minute {
		t.Fatalf("flow = %+v", c.Flow)
	}
	base := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"i","audience":"a","jwks":{"keys":[]}},"defaultOrigin":"https://app.example.com","flow":`
	for bad, code := range map[string]string{`{"mode":"monitor"}`: "config.FLOW_MODEL", `{"mode":"enforce","model":"/m"}`: "config.FLOW_MODE",
		`{"mode":"sometimes","model":"/m"}`: "config.FLOW_MODE", `{"mode":"monitor","model":"/m","windowSeconds":5}`: "config.FLOW",
		`{"mode":"monitor","model":7}`: "config.MALFORMED", `{"mode":"monitor","model":"/m","originFallback":"yes"}`: "config.FLOW", `[]`: "config.FLOW"} {
		_, err := ParseConfig(base+bad+`}`, flowT0, nil)
		var ce *ConfigError
		if !errors.As(err, &ce) || ce.Code != code {
			t.Errorf("%s: erro = %v, quero %s", bad, err, code)
		}
	}
}

func TestFlowEventSeesOnlyNamesAndHashesTheSession(t *testing.T) {
	c := flowConfig(t, `,"flow":{"mode":"monitor","model":"/m","sessionCookie":"SESSION"}`)
	e := flowEvent(&c.Flow, flowReq("/perfil/trocar?new=abc&confirm=abc&new=x"), "/perfil/trocar", nil, flowT0)
	if e.Origin != "203.0.113.9" {
		t.Errorf("origem = %q: vale o último salto, o que a borda escreveu", e.Origin)
	}
	if e.Session == "" || strings.Contains(e.Session, "segredo") || len(e.Session) != 16 {
		t.Errorf("sessão = %q", e.Session)
	}
	if !reflect.DeepEqual(e.Params, []string{"confirm", "new"}) {
		t.Errorf("params = %v", e.Params)
	}
	if e.FetchDest != "document" || e.FetchSite != "same-origin" || e.Method != "GET" || e.Path != "/perfil/trocar" {
		t.Errorf("evento = %+v", e)
	}
	jkt := "jkt-do-aparelho"
	if e2 := flowEvent(&c.Flow, flowReq("/perfil/trocar"), "/perfil/trocar", &jkt, flowT0); e2.Session == e.Session || strings.Contains(e2.Session, "jkt") {
		t.Errorf("com prova de posse a sessão é a chave do aparelho, em hash: %q", e2.Session)
	}
}

func TestFlowMonitorNeverChangesTheDecision(t *testing.T) {
	plain := flowGate(t, flowConfig(t, ""), nil, nil)
	audit := &memLog{}
	mon := flowGate(t, flowConfig(t, monitorFlow), flowModel(t), audit)
	direct := "/perfil/trocar?new=abc&confirm=abc"
	a, b := plain.Check(flowReq(direct)), mon.Check(flowReq(direct))
	if b.Flow == nil || b.Flow.Level != "medium" || b.Flow.Reason != flow.ReasonMissingPrerequisite {
		t.Fatalf("sinal = %+v", b.Flow)
	}
	if !a.Forward || !b.Forward || a.Status != b.Status || a.Kind != b.Kind || a.Reason != b.Reason || a.Body != b.Body {
		t.Fatalf("a decisão mudou: %+v / %+v", a, b)
	}
	if a.Flow != nil {
		t.Fatal("sem flow configurado não há sinal")
	}
	if !reflect.DeepEqual(a.Remove, b.Remove) || len(a.Set) != len(b.Set) || len(b.ResponseHeaders) != len(a.ResponseHeaders) || b.RateKey != a.RateKey {
		t.Fatalf("cabeçalhos mudaram: %+v / %+v", a, b)
	}
	if len(audit.records) != 1 || audit.records[0].FlowLevel != "medium" || audit.records[0].FlowReason != flow.ReasonMissingPrerequisite {
		t.Fatalf("log de decisão = %+v", audit.records)
	}
}

func TestFlowSignalInTheDecisionLogOnlyWhenThereIsOne(t *testing.T) {
	var out strings.Builder
	l := NewJSONDecisionLog(&out, 16, "genesis")
	l.Record(DecisionRecord{At: flowT0, Route: "legacy", Decision: "allow", Status: 200})
	l.Record(DecisionRecord{At: flowT0, Route: "legacy", Decision: "allow", Status: 200, FlowLevel: "medium", FlowReason: flow.ReasonMissingPrerequisite})
	l.Close()
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || strings.Contains(lines[0], "flow_") {
		t.Fatalf("linha sem sinal mudou: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"flow_level":"medium"`) || !strings.Contains(lines[1], `"flow_reason":"flow.missing_prerequisite"`) || strings.Contains(lines[1], "/perfil/trocar") {
		t.Fatalf("linha com sinal: %s", lines[1])
	}
}

func TestFlowMonitorWithoutModelDoesNotStart(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("o gate subiu em monitor sem o modelo")
		}
	}()
	flowGate(t, flowConfig(t, monitorFlow), nil, nil)
}

func TestFlowFollowsConfigReloadToOff(t *testing.T) {
	g := flowGate(t, flowConfig(t, monitorFlow), flowModel(t), nil)
	g.cfg.Store(flowConfig(t, ""))
	if d := g.Check(flowReq("/perfil/trocar?new=abc&confirm=abc")); !d.Forward || d.Flow != nil {
		t.Fatalf("depois da recarga para off: %+v", d.Flow)
	}
}

func TestFlowMonitorIsSilentOnTheLearnedPath(t *testing.T) {
	g := flowGate(t, flowConfig(t, monitorFlow), flowModel(t), nil)
	if d := g.Check(flowReq("/perfil/trocar")); d.Flow == nil || d.Flow.Level != "none" {
		t.Fatalf("ver o formulário: %+v", d.Flow)
	}
	if d := g.Check(flowReq("/perfil/trocar?new=abc&confirm=abc")); d.Flow.Level != "none" {
		t.Fatalf("enviar depois de ver: %+v", d.Flow)
	}
}

func TestRefusedRequestDoesNotPlantHistory(t *testing.T) {
	g := flowGate(t, flowConfig(t, monitorFlow), flowModel(t), nil)
	if d := g.Check(flowReq("/perfil/trocar;x")); d.Forward || d.Flow != nil {
		t.Fatalf("pedido recusado: %+v", d)
	}
	if d := g.Check(flowReq("/perfil/trocar?new=abc&confirm=abc")); d.Flow.Level != "medium" {
		t.Fatalf("o pedido recusado contou como caminho feito: %+v", d.Flow)
	}
}

// O pedido desafiado (429) não passou pelo gate, então não é avaliado nem entra no histórico; o mesmo pedido,
// depois de resolver o desafio, é avaliado na passagem final.
func TestChallengedRequestIsNotObservedUntilItPasses(t *testing.T) {
	f := newFixture(t, true)
	cfg := *f.g.cfg.Load()
	cfg.Flow = FlowConfig{Mode: "monitor", Model: "/m", Window: 30 * time.Minute, OriginFallback: true, MaxKeys: 1000}
	f.g.cfg.Store(&cfg)
	f.g.flow = newFlowScorer(&cfg.Flow, flowModel(t))
	f.posture.Set(true)
	d := f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", nil))
	if d.Kind != "challenge" || d.Flow != nil {
		t.Fatalf("desafiado: %+v flow=%+v", d.Kind, d.Flow)
	}
	if n := len(f.g.flow.Keys()); n != 0 {
		t.Fatalf("o pedido desafiado entrou no histórico: %d chaves", n)
	}
	tok := strings.TrimPrefix(d.ResponseHeaders[challenge.HeaderChallenge], "pow ")
	n, err := challenge.Solve(tok, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	d = f.g.Check(f.request(f.stray, "/v1/enroll", "new-user", map[string]string{challenge.HeaderSolution: tok + "~" + n}))
	if !d.Forward || d.Flow == nil {
		t.Fatalf("depois do desafio: %+v flow=%+v", d.Kind, d.Flow)
	}
	if n := len(f.g.flow.Keys()); n == 0 {
		t.Fatal("a passagem final não entrou no histórico")
	}
}
