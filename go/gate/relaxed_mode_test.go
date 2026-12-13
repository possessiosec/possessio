// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

// A regra do usuário cadastrado (BK-X3) só rodava nas rotas que exigem aparelho. Numa rota
// "dpop" em monitor ou off, o token ao portador de quem já cadastrou aparelho passava. Reusa r4 e proofFor.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

type downRegistry struct{}

func (downRegistry) FindByJKT(string) (*server.DeviceRecord, error) { return nil, errors.New("fora") }
func (downRegistry) HasBoundDevice(string) (bool, error)            { return false, errors.New("fora") }
func (downRegistry) Observe(Observation)                            {}

func bearer(f *r4fix, sub string, proofKey bool) *CheckRequest {
	tok := f.tok(sub, nil)
	r := bare("GET", "/v1/files/x")
	r.Headers["authorization"] = []string{"Bearer " + tok}
	if proofKey {
		r.Headers["authorization"] = []string{"DPoP " + tok}
		r.Headers["dpop"] = []string{f.proofFor(f.atk, "GET", "/v1/files/x", tok)}
	}
	return r
}

// Quem já cadastrou aparelho não passa com token sem posse numa rota dpop relaxada, com ou sem prova de outra chave.
func TestRelaxedEnrolledUserBearerRefusedOnDpopRouteInRelaxedModes(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		for _, withProof := range []bool{false, true} {
			f := r4(t, mode, false)
			if d := f.g.Check(bearer(f, "user-1", withProof)); d.Forward {
				t.Errorf("%s prova=%v: token ao portador de usuário cadastrado passou na rota dpop", mode, withProof)
			}
		}
	}
}

// O aparelho revogado ainda conta: revogar não devolve o dono ao caminho do token sem posse.
func TestRelaxedRevokedDeviceStillCountsOnDpopRoute(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		f.devs.Devices[0].Active = false
		if d := f.g.Check(bearer(f, "user-1", false)); d.Forward {
			t.Errorf("%s: token ao portador passou depois da revogação do aparelho", mode)
		}
	}
}

// Quem nunca cadastrou continua com o relaxamento: a mudança não transforma monitor em enforce.
func TestRelaxedUnenrolledUserStillRelaxedOnDpopRoute(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		if d := f.g.Check(bearer(f, "novo", false)); !d.Forward {
			t.Errorf("%s: usuário sem aparelho foi recusado na rota dpop relaxada (%s)", mode, d.Reason)
		}
	}
}

// O usuário cadastrado com token vinculado e a prova da própria chave passa na rota dpop em todo modo.
func TestRelaxedEnrolledUserWithBoundTokenPassesOnDpopRoute(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		tok := f.tok("user-1", f.dev)
		r := bare("GET", "/v1/files/x")
		r.Headers["authorization"] = []string{"DPoP " + tok}
		r.Headers["dpop"] = []string{f.proofFor(f.dev, "GET", "/v1/files/x", tok)}
		if d := f.g.Check(r); !d.Forward {
			t.Errorf("%s: pedido vinculado e provado foi recusado (%s)", mode, d.Reason)
		}
	}
}

// Sem o cadastro não dá para saber se o usuário tem aparelho: em modo relaxado isso não passa. Em enforce a rota
// dpop não consulta o cadastro, e a queda dele não derruba o pedido válido.
func TestRelaxedRegistryDownOnDpopRoute(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		f.g.registry = downRegistry{}
		if mode != "enforce" {
			if d := f.g.Check(bearer(f, "novo", false)); d.Forward {
				t.Errorf("%s: token passou sem resposta do cadastro", mode)
			}
			continue
		}
		if d := f.g.Check(f.own("GET", "/v1/files/x")); !d.Forward {
			t.Errorf("enforce: pedido válido na rota dpop caiu com o cadastro fora (%s)", d.Reason)
		}
	}
}

// O pedido que cumpre a exigência da rota dpop (token vinculado e a prova dele) não depende do
// cadastro em modo nenhum. Antes, com o cadastro fora, ele passava em enforce e caía com 503 em monitor e off.
func TestRelaxedConformingRequestOnDpopRouteDoesNotNeedRegistry(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		f.g.registry = downRegistry{}
		if d := f.g.Check(f.own("GET", "/v1/files/x")); !d.Forward {
			t.Errorf("%s: pedido conforme caiu com o cadastro fora (%d %s)", mode, d.Status, d.Reason)
		}
		g := r4(t, mode, false)
		g.g.Check(g.own("GET", "/v1/files/x"))
		if n := g.reg.bound.Load() + g.reg.byJKT.Load(); n != 0 {
			t.Errorf("%s: pedido conforme na rota dpop fez %d consultas ao cadastro", mode, n)
		}
	}
}

// Em enforce a rota dpop não faz consulta ao cadastro.
func TestRelaxedDpopRouteInEnforceDoesNotQueryRegistry(t *testing.T) {
	f := r4(t, "enforce", false)
	f.g.Check(f.own("GET", "/v1/files/x"))
	if n := f.reg.bound.Load() + f.reg.byJKT.Load(); n != 0 {
		t.Errorf("rota dpop em enforce fez %d consultas ao cadastro", n)
	}
}

// A borda renderizada para o nginx não limpava X-Possessio-Checks. Toda borda de referência
// tem de limpar cada nome de IdentityHeaders; um nome novo na lista sem a limpeza correspondente falha aqui.
func TestRelaxedRenderedEdgesClearEveryIdentityHeader(t *testing.T) {
	golden := "../../java/cli/src/test/resources/edge/golden/"
	for file, form := range map[string]func(string) string{
		"nginx/possessio.conf": func(h string) string {
			if h == "possessio-context" {
				return "proxy_set_header Possessio-Context $possessio_context;" // escrito por cima com a asserção do gate
			}
			return `proxy_set_header ` + http.CanonicalHeaderKey(h) + ` "";`
		},
		"envoy/envoy.yaml":      func(h string) string { return "- remove: " + h },
		"envoy-http/envoy.yaml": func(h string) string { return "- remove: " + h },
		"envoy-l2/envoy.yaml":   func(h string) string { return "- remove: " + h },
	} {
		raw, err := fs.ReadFile(os.DirFS(golden), file)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range IdentityHeaders {
			if !strings.Contains(string(raw), form(h)) {
				t.Errorf("%s não limpa %s", file, h)
			}
		}
	}
}

// sessionFix é o r4 com uma rota de sessão no lugar das rotas de token: /app/** com a exigência dada, e um módulo
// dbsc que responde "sem sessão".
func sessionFix(t *testing.T, mode, require string) *r4fix {
	t.Helper()
	f := r4(t, mode, false)
	jwk := pubJWK(f.idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "idp-1", "sig", "ES256"
	route := map[string]any{"id": "web", "match": "/app/**", "backend": "web", "require": require}
	if mode != "enforce" {
		route["mode"], route["owner"], route["setAt"], route["expiresAt"], route["changedBy"] = mode, "team", "2027-01-14T08:00:00Z", "2027-01-28T08:00:00Z", "maintainer@example.com"
	}
	raw, _ := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"defaultOrigin": chOrigin,
		"routes":        []any{route},
	})
	cfg, err := ParseConfig(string(raw), f.now, map[string]bool{"dbsc": true})
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return f.now }
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = NewWith(cfg, clock, server.NewMemoryReplayCache(clock), f.reg, server.AssertionKey{Kid: "k", Priv: priv},
		Options{Modules: []ProofModule{moduleFunc{r: Denied("dbsc.NO_SESSION", 401)}}})
	return f
}

// Uma correção anterior pulava a regra do usuário cadastrado quando ainda não havia falha
// registrada, e a exigência das rotas de sessão só é conferida depois. O token ao portador de quem tem aparelho,
// sem sessão, passava em monitor e off nessas rotas.
func TestRelaxedEnrolledUserBearerRefusedOnSessionRoutesInRelaxedModes(t *testing.T) {
	for _, require := range []string{"dbsc", "dbsc-or-dpop"} {
		for _, mode := range []string{"monitor", "off"} {
			f := sessionFix(t, mode, require)
			r := bare("GET", "/app/home")
			r.Headers["authorization"] = []string{"Bearer " + f.tok("user-1", nil)}
			if d := f.g.Check(r); d.Forward {
				t.Errorf("%s %s: token ao portador de usuário cadastrado passou sem sessão", require, mode)
			}
			n := bare("GET", "/app/home")
			n.Headers["authorization"] = []string{"Bearer " + f.tok("novo", nil)}
			if d := f.g.Check(n); !d.Forward {
				t.Errorf("%s %s: usuário sem aparelho foi recusado em modo relaxado (%s)", require, mode, d.Reason)
			}
		}
	}
}

// O corpo que não chegou inteiro ao gate só barra o pedido que passaria por causa do modo relaxado. O
// pedido que cumpriu a exigência da rota passa em monitor e em off como passa em enforce; o que não cumpriu
// continua recusado com request.BODY_NOT_INSPECTED.
func TestRelaxedUninspectedBodyOnlyBlocksRequestsRelaxedByMode(t *testing.T) {
	big := map[string][]string{"content-type": {"application/json"}, "content-length": {"102400"}}
	for _, mode := range allModes {
		f := r4(t, mode, false)
		own := f.own("POST", "/v1/files/x")
		for k, v := range big {
			own.Headers[k] = v
		}
		if d := f.g.Check(own); !d.Forward {
			t.Errorf("%s: pedido conforme com corpo grande recusado (%d %s)", mode, d.Status, d.Reason)
		}
		if mode == "enforce" {
			continue
		}
		legacy := bare("POST", "/v1/files/x")
		for k, v := range big {
			legacy.Headers[k] = v
		}
		if d := f.g.Check(legacy); d.Forward || d.Reason != "request.BODY_NOT_INSPECTED" {
			t.Errorf("%s: pedido sem prova com corpo não visto passou (%d %s)", mode, d.Status, d.Reason)
		}
	}
}
