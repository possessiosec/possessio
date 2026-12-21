// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// caseByID acha um caso do contrato do gate e devolve o caso e o pedido do primeiro passo.
func caseByID(t *testing.T, id string) (map[string]any, map[string]any) {
	t.Helper()
	for _, c := range contractCases(t, "gate") {
		if c["id"] == id {
			return c, c["steps"].([]any)[0].(map[string]any)["request"].(map[string]any)
		}
	}
	t.Fatalf("caso %s não encontrado", id)
	return nil, nil
}

func header(r map[string]any, name string) string {
	return r["headers"].(map[string]any)[name].([]any)[0].(string)
}

// boundTokenInMonitor: o token com cnf do caso htu-query-ignored numa rota dpop posta em monitor.
func boundTokenInMonitor(t *testing.T) (*harness, map[string]any) {
	t.Helper()
	c, r := caseByID(t, "htu-query-ignored")
	mon, _ := caseByID(t, "monitor-device-unknown")
	route := c["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)
	for _, k := range []string{"mode", "owner", "setAt", "expiresAt", "changedBy"} {
		route[k] = mon["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)[k]
	}
	h, err := newHarness(t, c)
	if err != nil {
		t.Fatal(err)
	}
	return h, r
}

// BK-X3: um token com cnf não deixa de ser vinculado porque o Authorization veio de um jeito que o gate não
// lê como um token só. O backend ainda pode ler o token; sem a prova dele, não passa em monitor.
func TestBoundTokenInUnreadableAuthorizationIsStillBound(t *testing.T) {
	h, r := boundTokenInMonitor(t)
	authz := header(r, "authorization")
	token := strings.SplitN(authz, " ", 2)[1]
	for name, values := range map[string][]any{
		"repetido":         {authz, authz},
		"separado por tab": {"DPoP\t" + token},
		"bearer e dpop":    {"Bearer x", authz},
		"com vírgula":      {"Bearer x, DPoP " + token},
	} {
		r["headers"] = map[string]any{"authorization": values}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s: token vinculado sem prova passou em monitor: %s %s", name, d.Kind, d.Reason)
		}
	}
	// A recusa estrutural não depende de identificar um vínculo.
	r["headers"] = map[string]any{"authorization": []any{"Basic YTpi", "Basic YTpj"}}
	if d := h.gate.Check(request(h, r)); d.Forward || d.Kind != "deny" || d.Reason != "token.MULTIPLE" {
		t.Errorf("controle: %s %s", d.Kind, d.Reason)
	}
}

// BK-X3: na rota com aparelho, o cadastro é consultado também quando o token não pôde ser verificado. O sub
// não verificado só serve para recusar: usuário com aparelho ativo não passa em monitor com o token dele quando a
// assinatura não pôde ser conferida (JWKS fora do ar) nem escondido num Authorization repetido. Assinatura que não
// confere, de vez, é outra coisa: o sub é texto de quem mandou e não vai ao cadastro, senão o monitor responderia
// diferente para quem tem e quem não tem aparelho (oráculo); o pedido tem a resposta de qualquer token forjado
// (monitor_oracle_test.go).
func TestRegisteredUserWithUnverifiedTokenIsStillBound(t *testing.T) {
	registered := func(t *testing.T, mutate func(c, r map[string]any)) Decision {
		c, r := caseByID(t, "monitor-user-with-device-other-key")
		mutate(c, r)
		h, err := newHarness(t, c)
		if err != nil {
			t.Fatal(err)
		}
		return h.gate.Check(request(h, r))
	}
	if d := registered(t, func(c, r map[string]any) { c["fixture"].(map[string]any)["down"] = []any{"jwks"} }); d.Forward {
		t.Errorf("JWKS fora do ar: %s %s", d.Kind, d.Reason)
	}
	if d := registered(t, func(c, r map[string]any) {
		a := header(r, "authorization")
		last := "A"
		if strings.HasSuffix(a, "A") {
			last = "B"
		}
		r["headers"].(map[string]any)["authorization"] = []any{a[:len(a)-1] + last}
	}); !d.Forward || d.Kind != "monitor-allow" {
		t.Errorf("assinatura trocada: %s %s; o sub de um token forjado não vai ao cadastro, e o monitor deixa passar como para quem não tem aparelho", d.Kind, d.Reason)
	}
	if d := registered(t, func(c, r map[string]any) {
		a := header(r, "authorization")
		r["headers"].(map[string]any)["authorization"] = []any{a, a}
	}); d.Forward {
		t.Errorf("Authorization repetido: %s %s", d.Kind, d.Reason)
	}
	// controle: o mesmo pedido de um usuário sem aparelho, com o JWKS fora do ar, não é recusado como vinculado
	d := registered(t, func(c, r map[string]any) {
		fx := c["fixture"].(map[string]any)
		fx["down"], fx["devices"] = []any{"jwks"}, []any{}
	})
	if d.Kind == "deny" {
		t.Errorf("controle sem aparelho: %s %s", d.Kind, d.Reason)
	}
}

// Cabeçalho de identidade escrito com sublinhado é ambíguo (há backend que lê "_" como "-"): recusado em todo
// modo, e a remoção continua valendo para o que sobe com a recusa.
func TestUnderscoreIdentityHeadersAreRefused(t *testing.T) {
	for _, mode := range []string{"enforce", "monitor", "off"} {
		h, r, _ := boundTokenMode(t, mode)
		r["headers"] = map[string]any{"x_possessio_user": []any{"vitima"}, "x_outra_coisa": []any{"fica"}}
		d := h.gate.Check(request(h, r))
		if d.Forward || d.Reason != "header.IDENTITY_SPELLING" {
			t.Fatalf("%s: forward=%v %s", mode, d.Forward, d.Reason)
		}
	}
	// cabeçalho comum com sublinhado não é de identidade e não muda nada
	h, r, _ := boundTokenMode(t, "off")
	r["headers"] = map[string]any{"x_outra_coisa": []any{"fica"}}
	if d := h.gate.Check(request(h, r)); d.Reason == "header.IDENTITY_SPELLING" {
		t.Fatalf("cabeçalho comum recusado: %s", d.Reason)
	}
}

// O jti fica no cache enquanto o proof ainda é aceito: um proof com iat no limite da tolerância do relógio,
// reapresentado no último segundo em que ainda vale, é replay.
func TestReplayEntryOutlivesTheProof(t *testing.T) {
	c, r := caseByID(t, "htu-query-ignored")
	fx := c["fixture"].(map[string]any)
	iat := time.Unix(fx["now"].(int64), 0).UTC()
	now := iat.Add(-60 * time.Second) // o relógio do cliente está 60 s adiantado: iat = agora + tolerância
	clock := func() time.Time { return now }
	cfg, err := ParseConfig(encodeJwks(c["config"].(map[string]any)), now, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := &fixtureRegistry{devices: devices(fx["devices"])}
	jwks := cfg.JwksInline
	key := privateKey(t, fx["assertionKey"].(map[string]any))
	g := NewWith(cfg, clock, server.NewMemoryReplayCache(clock), reg, key, Options{JwksFetch: func() (string, error) { return jwks, nil }})
	h := &harness{gate: g, cfg: cfg, registry: reg, clock: clock, jwks: key.PublicJWKS()}
	now = now.Add(100 * time.Millisecond)
	if d := g.Check(request(h, r)); !d.Forward {
		t.Fatalf("primeiro uso: %s %s", d.Kind, d.Reason)
	}
	now = iat.Add(300*time.Second + 500*time.Millisecond) // último segundo em que o iat ainda é aceito
	if d := g.Check(request(h, r)); d.Forward {
		t.Fatalf("replay no último segundo passou: %s", d.Kind)
	}
}
