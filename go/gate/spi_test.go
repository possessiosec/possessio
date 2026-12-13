// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Extensões só restringem, falha de extensão é 503, módulos de prova.

const monitorRoute = `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop","mode":"monitor",
"owner":"team","setAt":"2026-12-28T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z","changedBy":"x"}]`

func behaviorGate(t *testing.T, routes string, modules map[string]bool, o Options) *Gate {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	cfg, err := ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com","assertionLifetimeSeconds":30},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"callers":[{"id":"edge-envoy","edge":true}],"defaultOrigin":"https://api.example.com","routes":`+routes+`}`, now, modules)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return now }
	return NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &MemoryRegistry{}, server.AssertionKey{Kid: "gate-1", Priv: k}, o)
}

func plainBearer() *CheckRequest {
	return &CheckRequest{RequestID: "r1", Method: "GET", RawPath: "/v1/accounts", Authority: "api.example.com",
		Headers: map[string][]string{"authorization": {"Bearer abc.def.ghi"}}}
}

type extFunc struct {
	name string
	f    func(*Context, Decision) (*Decision, error)
}

func (x extFunc) Name() string                                     { return x.name }
func (x extFunc) Review(c *Context, d Decision) (*Decision, error) { return x.f(c, d) }

func TestExtensionCannotTurnARefusalIntoAnAllow(t *testing.T) {
	calls := 0
	loosen := extFunc{"bad", func(_ *Context, d Decision) (*Decision, error) {
		calls++
		return &Decision{Forward: true, Kind: "allow", Status: 200, Mode: d.Mode, RouteID: d.RouteID}, nil
	}}
	g := behaviorGate(t, "[]", nil, Options{Extensions: []DecisionExtension{loosen}})
	d := g.Check(plainBearer())
	if d.Forward || d.Reason != "proof.MISSING" || calls != 1 || g.DiscardedLoosening() != 1 {
		t.Fatal(d, calls)
	}
}

func TestExtensionMayRestrictAnAllowAndSeesTheBody(t *testing.T) {
	var bodies []string
	guard := extFunc{"guard", func(c *Context, d Decision) (*Decision, error) {
		if c.Request.BodySeen {
			bodies = append(bodies, string(c.Request.Body))
		} else {
			bodies = append(bodies, "<sem corpo>")
		}
		return &Decision{Kind: "deny", Status: 403, Reason: "guard.CONTRACT", Remove: d.Remove, Body: `{"error":"forbidden"}`}, nil
	}}
	g := behaviorGate(t, monitorRoute, nil, Options{Extensions: []DecisionExtension{guard}})
	d := g.Check(plainBearer())
	if d.Forward || d.Kind != "deny" || d.Reason != "guard.CONTRACT" || d.Set["possessio-context"] != "" || d.Mode != "monitor" || d.RouteID != "accounts" {
		t.Fatal(d)
	}
	g.Check(&CheckRequest{RequestID: "r2", Method: "POST", RawPath: "/v1/accounts", Body: []byte(`{"amount":1}`), BodySeen: true})
	if strings.Join(bodies, "|") != `<sem corpo>|{"amount":1}` {
		t.Fatal(bodies)
	}
}

func TestExtensionMayRefuseWithGuardStatuses(t *testing.T) {
	for _, st := range []int{400, 404, 405, 413, 415} {
		guard := extFunc{"guard", func(_ *Context, d Decision) (*Decision, error) {
			return &Decision{Kind: "deny", Status: st, Reason: "guard.contract_violation"}, nil
		}}
		if d := behaviorGate(t, monitorRoute, nil, Options{Extensions: []DecisionExtension{guard}}).Check(plainBearer()); d.Status != st {
			t.Fatal(d)
		}
	}
}

func TestExtensionFailureIsUnavailableNeverAllow(t *testing.T) {
	for _, x := range []DecisionExtension{
		extFunc{"boom", func(*Context, Decision) (*Decision, error) { panic("x") }},
		extFunc{"err", func(*Context, Decision) (*Decision, error) { return nil, errors.New("x") }},
	} {
		d := behaviorGate(t, monitorRoute, nil, Options{Extensions: []DecisionExtension{x}}).Check(plainBearer())
		if d.Status != 503 || d.Reason != "unavailable.INTERNAL" || d.Forward {
			t.Fatal(x.Name(), d)
		}
	}
}

type moduleFunc struct {
	bound bool
	r     ModuleResult
	err   error
}

func (moduleFunc) Requirement() string                       { return "dbsc" }
func (m moduleFunc) Bound(*Context) (bool, error)            { return m.bound, m.err }
func (m moduleFunc) Evaluate(*Context) (ModuleResult, error) { return m.r, m.err }

const dbscRoute = `[{"id":"web","match":"/app/**","require":"dbsc"}]`

const dbscMonitor = `[{"id":"web","match":"/app/**","require":"dbsc","mode":"monitor",
"owner":"team","setAt":"2026-12-28T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z","changedBy":"x"}]`

func appHome() *CheckRequest {
	return &CheckRequest{RequestID: "r", Method: "GET", RawPath: "/app/home"}
}

func TestModuleRequirementNeedsARegisteredModule(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("subiu sem o módulo")
		}
	}()
	behaviorGate(t, dbscRoute, map[string]bool{"dbsc": true}, Options{})
}

func TestModuleDecidesTheDbscRoute(t *testing.T) {
	mods := map[string]bool{"dbsc": true}
	d := behaviorGate(t, dbscRoute, mods, Options{Modules: []ProofModule{moduleFunc{r: Denied("dbsc.NO_SESSION", 401)}}}).Check(appHome())
	if d.Reason != "dbsc.NO_SESSION" || d.Status != 401 || d.Kind != "deny" {
		t.Fatal(d)
	}
	// sem token nem DPoP: a sessão é a prova
	d = behaviorGate(t, dbscRoute, mods, Options{Modules: []ProofModule{moduleFunc{r: Passed()}}}).Check(appHome())
	if !d.Forward || d.Kind != "allow" || d.Set["possessio-context"] == "" {
		t.Fatal(d)
	}
	ch := ChallengeResult("dbsc.REFRESH_REQUIRED", map[string]string{"sec-session-challenge": `"c";id="s"`})
	d = behaviorGate(t, dbscRoute, mods, Options{Modules: []ProofModule{moduleFunc{bound: true, r: ch}}}).Check(appHome())
	if d.Kind != "challenge" || d.Status != 401 || d.ResponseHeaders["sec-session-challenge"] == "" {
		t.Fatal(d)
	}
}

func TestBoundSessionCannotBeDowngradedByMonitor(t *testing.T) { // BK-X3
	mods := map[string]bool{"dbsc": true}
	unbound := behaviorGate(t, dbscMonitor, mods, Options{Modules: []ProofModule{moduleFunc{r: Denied("dbsc.NO_SESSION", 401)}}}).Check(appHome())
	if !unbound.Forward || unbound.Kind != "monitor-allow" {
		t.Fatal("sessão não vinculada em monitor passa e registra:", unbound)
	}
	ch := ChallengeResult("dbsc.REFRESH_REQUIRED", nil)
	bound := behaviorGate(t, dbscMonitor, mods, Options{Modules: []ProofModule{moduleFunc{bound: true, r: ch}}}).Check(appHome())
	if bound.Forward {
		t.Fatal("sessão vinculada sem cookie curto passou em monitor:", bound)
	}
}

func TestModuleDependencyDownIsUnavailable(t *testing.T) {
	m := moduleFunc{err: ErrUnavailable}
	d := behaviorGate(t, dbscMonitor, map[string]bool{"dbsc": true}, Options{Modules: []ProofModule{m}}).Check(appHome())
	if d.Forward || d.Status != 503 || d.Reason != "unavailable.MODULE" {
		t.Fatal(d)
	}
}

const dbscOrDpopMonitor = `[{"id":"web","match":"/app/**","require":"dbsc-or-dpop","mode":"monitor",
"owner":"team","setAt":"2026-12-28T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z","changedBy":"x"}]`

// BK-X3: numa rota dbsc-or-dpop, mandar um cabeçalho DPoP qualquer não pode tirar a sessão vinculada da conta.
func TestBoundSessionCannotBeDowngradedByAddingADpopHeader(t *testing.T) {
	mods := map[string]bool{"dbsc": true}
	ch := ChallengeResult("dbsc.REFRESH_REQUIRED", nil)
	req := appHome()
	req.Headers = map[string][]string{"dpop": {"qualquer.coisa.aqui"}}
	bound := behaviorGate(t, dbscOrDpopMonitor, mods, Options{Modules: []ProofModule{moduleFunc{bound: true, r: ch}}}).Check(req)
	if bound.Forward {
		t.Fatal("sessão vinculada passou em monitor só por trazer um cabeçalho DPoP:", bound)
	}
	unbound := behaviorGate(t, dbscOrDpopMonitor, mods, Options{Modules: []ProofModule{moduleFunc{r: Denied("dbsc.NO_SESSION", 401)}}}).Check(req)
	if !unbound.Forward || unbound.Kind != "monitor-allow" {
		t.Fatal("sem sessão vinculada, monitor passa e registra:", unbound)
	}
}

// mixedGate monta o gate do caso de contrato htu-query-ignored (token com cnf e proof válidos, allow em enforce)
// com a rota trocada para dbsc-or-dpop e o módulo de sessão dado.
func mixedGate(t *testing.T, m ProofModule) (*harness, map[string]any) {
	t.Helper()
	var base map[string]any
	for _, c := range contractCases(t, "gate") {
		if c["id"] == "htu-query-ignored" {
			base = c
		}
	}
	if base == nil {
		t.Fatal("caso base não encontrado")
	}
	cfgMap := base["config"].(map[string]any)
	cfgMap["routes"].([]any)[0].(map[string]any)["require"] = "dbsc-or-dpop"
	fx := base["fixture"].(map[string]any)
	now := time.Unix(fx["now"].(int64), 0).UTC()
	clock := func() time.Time { return now }
	cfg, err := ParseConfig(encodeJwks(cfgMap), now, map[string]bool{"dbsc": true})
	if err != nil {
		t.Fatal(err)
	}
	reg := &fixtureRegistry{devices: devices(fx["devices"])}
	jwks := cfg.JwksInline
	key := privateKey(t, fx["assertionKey"].(map[string]any))
	g := NewWith(cfg, clock, server.NewMemoryReplayCache(clock), reg, key, Options{
		JwksFetch: func() (string, error) { return jwks, nil },
		Modules:   []ProofModule{m},
	})
	h := &harness{gate: g, cfg: cfg, registry: reg, clock: clock, jwks: key.PublicJWKS()}
	return h, base["steps"].([]any)[0].(map[string]any)["request"].(map[string]any)
}

// BK-X3: na rota mista, uma credencial DPoP válida (de qualquer conta) não dispensa a prova da sessão DBSC
// vinculada que o pedido traz. Sem isso, um cookie de sessão roubado passaria junto com o token do atacante.
func TestMixedRouteBoundSessionNeedsItsProofEvenWithValidDpop(t *testing.T) {
	h, r := mixedGate(t, moduleFunc{bound: true, r: ChallengeResult("dbsc.REFRESH_REQUIRED", nil)})
	if d := h.gate.Check(request(h, r)); d.Forward {
		t.Fatalf("sessão vinculada sem a prova passou em enforce com uma credencial DPoP válida: %s %s", d.Kind, d.Reason)
	}
	h, r = mixedGate(t, moduleFunc{bound: true, r: Passed()})
	if d := h.gate.Check(request(h, r)); !d.Forward {
		t.Fatalf("sessão vinculada com a prova e DPoP válido deveria passar: %s %s", d.Kind, d.Reason)
	}
	h, r = mixedGate(t, moduleFunc{r: Denied("dbsc.NO_SESSION", 401)})
	if d := h.gate.Check(request(h, r)); !d.Forward {
		t.Fatalf("sem sessão vinculada, a credencial DPoP válida basta na rota mista: %s %s", d.Kind, d.Reason)
	}
}

// Módulo de sessão fora do ar na rota mista: sem saber se há sessão vinculada, não passa (BK-X3, BK-X5).
func TestMixedRouteModuleDownNeverAllows(t *testing.T) {
	h, r := mixedGate(t, moduleFunc{err: ErrUnavailable})
	if d := h.gate.Check(request(h, r)); d.Forward || d.Status != 503 {
		t.Fatalf("módulo fora do ar: %s status %d", d.Kind, d.Status)
	}
}

// Rota mista pelo caminho da sessão: sem cabeçalho DPoP e sem Authorization, a sessão DBSC com a prova basta.
func TestMixedRouteSessionPathNeedsNoToken(t *testing.T) {
	h, r := mixedGate(t, moduleFunc{bound: true, r: Passed()})
	r["headers"] = map[string]any{}
	if d := h.gate.Check(request(h, r)); !d.Forward {
		t.Fatalf("sessão vinculada com a prova, sem token: %s %s", d.Kind, d.Reason)
	}
	h, r = mixedGate(t, moduleFunc{bound: true, r: ChallengeResult("dbsc.REFRESH_REQUIRED", nil)})
	r["headers"] = map[string]any{}
	if d := h.gate.Check(request(h, r)); d.Forward {
		t.Fatalf("sessão vinculada sem a prova passou: %s %s", d.Kind, d.Reason)
	}
}

// BK-S1 na rota mista: pelo caminho do token, um token ao portador com proof de uma chave qualquer não prova
// posse e não passa em enforce, como na rota dpop.
func TestMixedRouteTokenPathNeedsABoundToken(t *testing.T) {
	c, r := caseByID(t, "monitor-device-unknown") // token sem cnf, esquema DPoP, proof válido de uma chave qualquer
	cfgMap := c["config"].(map[string]any)
	cfgMap["routes"] = []any{map[string]any{"id": "accounts", "match": "/v1/accounts/**", "origin": "https://api.example.com",
		"backend": "accounts-api", "require": "dbsc-or-dpop"}}
	fx := c["fixture"].(map[string]any)
	now := time.Unix(fx["now"].(int64), 0).UTC()
	clock := func() time.Time { return now }
	cfg, err := ParseConfig(encodeJwks(cfgMap), now, map[string]bool{"dbsc": true})
	if err != nil {
		t.Fatal(err)
	}
	reg := &fixtureRegistry{}
	jwks := cfg.JwksInline
	key := privateKey(t, fx["assertionKey"].(map[string]any))
	g := NewWith(cfg, clock, server.NewMemoryReplayCache(clock), reg, key, Options{
		JwksFetch: func() (string, error) { return jwks, nil },
		Modules:   []ProofModule{moduleFunc{r: Denied("dbsc.NO_SESSION", 401)}},
	})
	h := &harness{gate: g, cfg: cfg, registry: reg, clock: clock, jwks: key.PublicJWKS()}
	if d := g.Check(request(h, r)); d.Forward || d.Reason != "binding.UNBOUND_TOKEN" {
		t.Fatalf("token sem vínculo com proof de chave qualquer na rota mista: %s %s", d.Kind, d.Reason)
	}
}
