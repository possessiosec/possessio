// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/server"
)

// Rotas "require": "reonboard" (S-0018, reonboard.md §12): o navegador da aplicação legada vai ao fluxo do
// re-onboarding; o aparelho nativo prova DPoP + cadastro antes; extensões e desafio vêm antes do fluxo.

type flowCall struct {
	device bool
	ctx    *Context
}

type stubFlow struct {
	calls   []flowCall
	reports []string
	answer  Decision
	err     error
}

func (s *stubFlow) Requirement() string { return "reonboard" }
func (s *stubFlow) Handle(ctx *Context, device bool) (Decision, error) {
	s.calls = append(s.calls, flowCall{device, ctx})
	return s.answer, s.err
}
func (s *stubFlow) Report(_ *Context, reason string) { s.reports = append(s.reports, reason) }

type browserFixture struct {
	*fixture
	flow *stubFlow
}

func newBrowserFixture(t *testing.T, withChallenge bool, exts ...DecisionExtension) *browserFixture {
	t.Helper()
	f := &fixture{now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), posture: &challenge.MutablePosture{}}
	f.idp, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.dev, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.stray, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := pubJWK(f.idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "idp-1", "sig", "ES256"
	raw, _ := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"defaultOrigin": chOrigin,
		"routes": []any{
			map[string]any{"id": "web", "match": "/**", "backend": "legacy", "require": "reonboard"},
			map[string]any{"id": "enroll", "match": "/v1/enroll", "backend": "enroll", "require": "dpop"},
		},
		"challenge": map[string]any{"underAttackBits": 12, "difficultyBits": 12},
	})
	cfg, err := ParseConfig(string(raw), f.now, map[string]bool{"reonboard": true})
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return f.now }
	jkt, _ := server.Thumbprint(pubJWK(f.dev))
	reg := &MemoryRegistry{Devices: []*server.DeviceRecord{{DeviceID: "d1", Subject: "user-1", RegisteredJKTs: []string{jkt}, Active: true}}}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	replay := server.NewMemoryReplayCache(clock)
	flow := &stubFlow{answer: Decision{Forward: true, Set: map[string]string{"cookie": "app=1"}}}
	f.g = NewWith(cfg, clock, replay, reg, server.AssertionKey{Kid: "k", Priv: priv}, Options{Browser: flow, Extensions: exts})
	if withChallenge {
		e, err := challenge.New(*cfg.Challenge, challenge.Options{Key: []byte(strings.Repeat("k", 32)), Clock: clock, Replay: replay, Posture: f.posture})
		if err != nil {
			t.Fatal(err)
		}
		f.g.WithChallenge(e)
	}
	return &browserFixture{f, flow}
}

// browser é o pedido de um navegador: sem DPoP nem token, com o cookie da aplicação.
func browserReq(method, path string, extra map[string]string) *CheckRequest {
	h := map[string][]string{"cookie": {"app=1; __Host-pk=s"}, "accept": {"text/html"}}
	for k, v := range extra {
		h[k] = []string{v}
	}
	return &CheckRequest{RequestID: "r", Method: method, RawPath: path, Authority: "api.example.com", Headers: h, SourceAddress: "203.0.113.7"}
}

func (f *browserFixture) native(key *ecdsa.PrivateKey, method, path, sub string) *CheckRequest {
	jkt, _ := server.Thumbprint(pubJWK(key))
	now := f.now.Unix()
	tok := sign(f.idp, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"},
		map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": sub, "iat": now, "exp": now + 600, "cnf": map[string]any{"jkt": jkt}})
	proof := sign(key, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": pubJWK(key)},
		map[string]any{"jti": fmt.Sprintf("jti-%08d", f.jti.Add(1)), "htm": method, "htu": chOrigin + path, "iat": now, "ath": server.Ath(tok)})
	return &CheckRequest{RequestID: "r", Method: method, RawPath: path, Authority: "api.example.com",
		Headers: map[string][]string{"authorization": {"DPoP " + tok}, "dpop": {proof}}, SourceAddress: "203.0.113.7"}
}

func TestBrowserRouteNeedsTheFlowModule(t *testing.T) {
	raw := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"i","audience":"a","jwksUri":"https://idp.example.com/jwks"},` +
		`"defaultOrigin":"https://api.example.com","routes":[{"id":"web","match":"/**","require":"reonboard"}]}`
	_, err := ParseConfig(raw, time.Now(), nil)
	var ce *ConfigError
	if !errors.As(err, &ce) || ce.Code != "config.MODULE_MISSING" {
		t.Fatalf("rota reonboard sem o módulo: %v", err)
	}
	cfg, err := ParseConfig(raw, time.Now(), map[string]bool{"reonboard": true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("o gate subiu com rota reonboard sem fluxo registrado")
		}
	}()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	NewWith(cfg, time.Now, server.NewMemoryReplayCache(time.Now), &MemoryRegistry{}, server.AssertionKey{Kid: "k", Priv: priv}, Options{})
}

// O navegador não traz DPoP nem token: vai ao fluxo como não-aparelho, e a passagem leva a asserção do gate.
func TestBrowserWithoutProofGoesToTheFlow(t *testing.T) {
	f := newBrowserFixture(t, false)
	d := f.g.Check(browserReq("GET", "/account?x=1", map[string]string{"authorization": "Basic YTpi"}))
	if len(f.flow.calls) != 1 || f.flow.calls[0].device {
		t.Fatalf("chamadas do fluxo: %+v", f.flow.calls)
	}
	c := f.flow.calls[0].ctx
	if c.Path != "/account" || c.RouteID != "web" || c.Mode != "enforce" || c.Upstream["possessio-context"] == "" {
		t.Fatalf("contexto do fluxo: %+v", c)
	}
	if !d.Forward || d.Kind != "allow" || d.Set["possessio-context"] == "" || d.Set["cookie"] != "app=1" || d.RouteID != "web" {
		t.Fatalf("passagem: %+v", d)
	}
	for _, h := range IdentityHeaders {
		if !contains(d.Remove, h) {
			t.Errorf("%s fora da remoção", h)
		}
	}
}

// O fluxo não troca a asserção nem escreve cabeçalho de identidade para o backend.
func TestBrowserFlowCannotForgeIdentity(t *testing.T) {
	f := newBrowserFixture(t, false)
	f.flow.answer = Decision{Forward: true, Set: map[string]string{"possessio-context": "forjado", "x-possessio-user": "admin", "cookie": "app=1"}}
	d := f.g.Check(browserReq("GET", "/account", nil))
	if !d.Forward || d.Set["possessio-context"] == "forjado" || d.Set["x-possessio-user"] != "" || d.Set["cookie"] != "app=1" {
		t.Fatalf("%+v", d)
	}
}

// O gate responde no lugar do backend (páginas do onboarding, login legado): status, cabeçalhos e cookies do fluxo.
func TestBrowserFlowAnswersInPlaceOfTheBackend(t *testing.T) {
	f := newBrowserFixture(t, false)
	f.flow.answer = Decision{Kind: "respond", Status: 303, ResponseHeaders: map[string]string{"location": "/.possessio/passkey"},
		ResponseCookies: []string{"a=1; Path=/", "b=2; Path=/"}}
	l := &chLog{}
	f.g.audit = l
	d := f.g.Check(browserReq("GET", "/account", nil))
	if d.Forward || d.Kind != "respond" || d.Status != 303 || d.ResponseHeaders["location"] != "/.possessio/passkey" ||
		len(d.ResponseCookies) != 2 || d.Mode != "enforce" || d.RouteID != "web" || !contains(d.Remove, "possessio-context") {
		t.Fatalf("%+v", d)
	}
	if len(l.got) != 1 || l.got[0].Decision != "respond" || l.got[0].Status != 303 {
		t.Fatalf("log de decisão: %+v", l.got)
	}
}

func TestBrowserFlowErrorIsUnavailable(t *testing.T) {
	f := newBrowserFixture(t, false)
	f.flow.err = errors.New("cadastro fora do ar")
	if d := f.g.Check(browserReq("GET", "/account", nil)); d.Forward || d.Status != 503 || d.Reason != "unavailable.REONBOARD" {
		t.Fatalf("%+v", d)
	}
}

// BK-O74: o aparelho nativo prova DPoP e cadastro no núcleo e chega ao fluxo como aparelho; o jti é gravado.
func TestNativeDeviceProvesBeforeTheFlow(t *testing.T) {
	f := newBrowserFixture(t, false)
	req := f.native(f.dev, "GET", "/account", "user-1")
	d := f.g.Check(req)
	if len(f.flow.calls) != 1 || !f.flow.calls[0].device || f.flow.calls[0].ctx.DeviceID == nil || *f.flow.calls[0].ctx.DeviceID != "d1" {
		t.Fatalf("aparelho nativo no fluxo: %+v", f.flow.calls)
	}
	if !d.Forward || d.Set["possessio-context"] == "" {
		t.Fatalf("%+v", d)
	}
	// a mesma prova de novo: jti repetido, recusado antes do fluxo
	if d := f.g.Check(req); d.Forward || d.Reason != "proof.JTI" || len(f.flow.calls) != 1 {
		t.Fatalf("replay da prova: %+v, %d chamadas", d, len(f.flow.calls))
	}
}

// Quem apresenta DPoP ou token vinculado e falha não cai no fluxo do navegador (sem rebaixamento, BK-X3).
func TestFailedNativeProofDoesNotFallBackToBrowser(t *testing.T) {
	f := newBrowserFixture(t, false)
	for name, req := range map[string]*CheckRequest{
		"chave fora do cadastro": f.native(f.stray, "GET", "/account", "user-1"),
		"token de outro usuário": f.native(f.dev, "GET", "/account", "user-2"),
	} {
		if d := f.g.Check(req); d.Forward {
			t.Errorf("%s: passou %+v", name, d)
		}
	}
	strip := f.native(f.dev, "GET", "/account", "user-1")
	delete(strip.Headers, "dpop") // token DPoP sem a prova
	if d := f.g.Check(strip); d.Forward || d.Status != 401 {
		t.Errorf("token vinculado sem prova: %+v", d)
	}
	if len(f.flow.calls) != 0 {
		t.Fatalf("o fluxo do navegador foi chamado: %+v", f.flow.calls)
	}
}

// BK-CH03 e S-0018: o guard (extensão) vê o pedido antes do fluxo; uma recusa dele não chega ao re-onboarding.
func TestExtensionDenyBeforeTheFlow(t *testing.T) {
	ext := fixedExt{"guard", &Decision{Kind: "deny", Status: 403, Reason: "guard.CONTRACT", Body: `{"error":"forbidden"}`}}
	f := newBrowserFixture(t, false, ext)
	if d := f.g.Check(browserReq("POST", "/login", nil)); d.Forward || d.Reason != "guard.CONTRACT" || len(f.flow.calls) != 0 {
		t.Fatalf("%+v, %d chamadas", d, len(f.flow.calls))
	}
}

// O desafio anti-robô vem antes do fluxo (o login legado e o onboarding também são protegidos); com o passe, o
// fluxo responde e o passe vai junto. Prova forjada ou repetida é relatada ao fluxo (sinal S5 da sessão).
func TestChallengeBeforeTheFlowAndReported(t *testing.T) {
	f := newBrowserFixture(t, true)
	f.posture.Set(true)
	d := f.g.Check(browserReq("POST", "/login", nil))
	if d.Kind != "challenge" || d.Status != 429 || len(f.flow.calls) != 0 {
		t.Fatalf("sob ataque: %+v", d)
	}
	tok := strings.TrimPrefix(d.ResponseHeaders[challenge.HeaderChallenge], "pow ")
	if d := f.g.Check(browserReq("POST", "/login", map[string]string{challenge.HeaderSolution: tok + "~forjado"})); d.Kind != "challenge" ||
		len(f.flow.reports) != 1 || f.flow.reports[0] != "challenge.INVALID" {
		t.Fatalf("prova forjada: %+v %v", d, f.flow.reports)
	}
	n, err := challenge.Solve(tok, 1<<22)
	if err != nil {
		t.Fatal(err)
	}
	f.flow.answer = Decision{Kind: "respond", Status: 200, Body: "<p>ok</p>", ResponseHeaders: map[string]string{"content-type": "text/html"}}
	d = f.g.Check(browserReq("POST", "/login", map[string]string{challenge.HeaderSolution: tok + "~" + n}))
	if d.Kind != "respond" || d.ResponseHeaders[challenge.HeaderPass] == "" || d.ResponseHeaders["content-type"] != "text/html" || len(f.flow.calls) != 1 {
		t.Fatalf("com o passe: %+v", d)
	}
	if d := f.g.Check(browserReq("POST", "/login", map[string]string{challenge.HeaderSolution: tok + "~" + n})); d.Kind != "challenge" ||
		len(f.flow.reports) != 2 || f.flow.reports[1] != "challenge.REPLAY" {
		t.Fatalf("prova repetida: %+v %v", d, f.flow.reports)
	}
}

// As outras rotas não mudam: dpop continua exigindo a prova e nunca chega ao fluxo.
func TestOtherRoutesUnchanged(t *testing.T) {
	f := newBrowserFixture(t, false)
	if d := f.g.Check(browserReq("POST", "/v1/enroll", nil)); d.Forward || d.Status != 401 || len(f.flow.calls) != 0 {
		t.Fatalf("%+v", d)
	}
}
