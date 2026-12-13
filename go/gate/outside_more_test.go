// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func unsignedJWT(payload string) string {
	b := base64.RawURLEncoding.EncodeToString
	return b([]byte(`{"alg":"ES256"}`)) + "." + b([]byte(payload)) + ".c2ln"
}

// token vinculado em outro cabeçalho que o backend lê (não Authorization, não cookie, não query).
func TestBoundTokenInAnyOtherHeaderIsRefused(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		for _, hv := range []struct{ name, val string }{
			{"x-access-token", "TOK"}, {"proxy-authorization", "DPoP TOK"}, {"x-authorization", "Bearer TOK"}, {"x-amzn-oidc-data", "TOK"},
		} {
			h, r, tok := boundTokenMode(t, mode)
			r["path"] = "/v1/accounts"
			r["headers"] = map[string]any{hv.name: []any{strings.ReplaceAll(hv.val, "TOK", tok)}}
			if d := h.gate.Check(request(h, r)); d.Forward {
				t.Errorf("%s %s: token vinculado passou (%s %s)", mode, hv.name, d.Kind, d.Reason)
			}
		}
	}
}

// rota com aparelho, usuário com aparelho; o token dele fora do Authorization é ignorado se houver qualquer
// token no Authorization (todo sub de fora vai ao cadastro).
func TestEverySubjectOutsideAuthorizationIsChecked(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		c, r := caseByID(t, "monitor-user-with-device-as-bearer")
		c["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)["mode"] = mode
		h, err := newHarness(t, c)
		if err != nil {
			t.Fatal(err)
		}
		tok := strings.SplitN(header(r, "authorization"), " ", 2)[1]
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle: passou", mode)
		}
		for name, hs := range map[string]map[string]any{
			"authz opaco + cookie":   {"authorization": []any{"Bearer opaque-attacker"}, "cookie": []any{"session=" + tok}},
			"authz opaco + query":    {"authorization": []any{"Bearer opaque-attacker"}},
			"dois cookies, 1o outro": {"cookie": []any{"a=" + unsignedJWT(`{"sub":"user-2"}`) + "; b=" + tok}},
		} {
			r2 := cloneReq(r)
			r2["headers"] = hs
			if name == "authz opaco + query" {
				r2["path"] = "/v1/accounts?t=" + tok
			}
			if d := h.gate.Check(request(h, r2)); d.Forward {
				t.Errorf("%s %s: token do usuário com aparelho passou (%s %s)", mode, name, d.Kind, d.Reason)
			}
		}
	}
}

// cookie JSON com o token vinculado e outro campo com ponto: a varredura acha o JWT dentro do JSON.
func TestBoundTokenInsideJSONIsRefused(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		h, r, tok := boundTokenMode(t, mode)
		r["path"] = "/v1/accounts"
		js := `{"access_token":"` + tok + `","token_type":"DPoP","scope":"accounts.read"}`
		for _, v := range []string{js, url.QueryEscape(js), url.PathEscape(js)} {
			r["headers"] = map[string]any{"cookie": []any{"auth=" + v}}
			if d := h.gate.Check(request(h, r)); d.Forward {
				t.Errorf("%s %.30q: token vinculado em cookie JSON passou (%s %s)", mode, v, d.Kind, d.Reason)
			}
		}
		r["path"] = "/v1/accounts?auth=" + url.QueryEscape(js)
		r["headers"] = map[string]any{}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s query JSON: token vinculado passou (%s %s)", mode, d.Kind, d.Reason)
		}
	}
}

// access_token na query é recusado em rota de token; grafias que PHP e outros leem como access_token, não.
func TestAccessTokenQuerySpellingsAreRefused(t *testing.T) {
	h, r, _ := boundTokenMode(t, "enforce")
	base := r["path"].(string)
	r["path"] = base + "&access_token=x"
	if d := h.gate.Check(request(h, r)); d.Forward || d.Reason != "token.QUERY" {
		t.Fatalf("controle: %s %s", d.Kind, d.Reason)
	}
	for _, q := range []string{"access.token", "access%20token", "access+token", "access[token", "access_token%00", "access_token[]"} {
		h, r, _ := boundTokenMode(t, "enforce")
		r["path"] = base + "&" + q + "=x"
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s: passou em enforce (%s %s), access_token passaria como recusado", q, d.Kind, d.Reason)
		}
	}
}

// chaves com caixa mista vindas de outro chamador de Check são lidas.
func TestMixedCaseHeaderKeysAreRead(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		h, r, tok := boundTokenMode(t, mode)
		r["headers"] = map[string]any{"Authorization": []any{"DPoP " + tok}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s: Authorization com caixa mista passou (%s %s)", mode, d.Kind, d.Reason)
		}
	}
}

// Fora da rota do navegador, um Authorization único que o gate não lê como token continua recusado em todos os
// modos (decisão do mantenedor, 06/12: credencial ilegível é ambígua).
func TestUnreadableAuthorizationIsRefusedOnTokenRoutes(t *testing.T) {
	for _, v := range []string{"Bearer 1|AbCdEf", "Bearer abc:def", ""} {
		if a := readAuthorization([]string{v}); a.state != credentialInvalid {
			t.Errorf("%q: state=%d, devia ser ilegível", v, a.state)
		}
	}
}

// Na rota do navegador, o Authorization da aplicação legada segue com ela, mas nunca quando pode esconder um
// token vinculado.
func TestReonboardLegacyAuthorizationCannotHideBoundToken(t *testing.T) {
	cnf := unsignedJWT(`{"sub":"user-9","cnf":{"jkt":"abc"}}`)
	for _, v := range []string{"Bearer 1|" + cnf, "Bearer \"" + cnf + "\"", "Bearer " + cnf + ",", "Bearer " + url.QueryEscape(cnf) + "|x", "DPoP 1|abc"} {
		f := newBrowserFixture(t, false)
		if d := f.g.Check(browserReq("GET", "/account", map[string]string{"authorization": v})); d.Forward {
			t.Errorf("%.40q: passou na rota do navegador (%s %s)", v, d.Kind, d.Reason)
		}
	}
}

func TestReonboardLegacyTrafficStillPasses(t *testing.T) {
	jwt := unsignedJWT(`{"sub":"user-9","iss":"legacy"}`)
	for name, extra := range map[string]map[string]string{
		"sanctum bearer":        {"authorization": "Bearer 1|AbCdEf"},
		"authorization vazio":   {"authorization": ""},
		"cookie jwt + vírgulas": {"cookie": "app=1; id=" + jwt + "; prefs=a,b,c"},
		"query id_token":        {},
	} {
		f := newBrowserFixture(t, false)
		path := "/account"
		if name == "query id_token" {
			path += "?id_token=" + jwt
		}
		d := f.g.Check(browserReq("GET", path, extra))
		if !d.Forward {
			t.Errorf("%s: navegador legado recusado na rota reonboard (%s %d %s)", name, d.Kind, d.Status, d.Reason)
		}
	}
}

// cnf que a leitura estrita do gate não lê (chave repetida, base64 padrão) conta como vinculado, no Authorization e
// fora dele.
func TestUnreadableCnfCountsAsBound(t *testing.T) {
	dup := unsignedJWT(`{"sub":"user-1","cnf":{"jkt":"a"},"cnf":{"jkt":"b"}}`)
	std := "eyJhbGciOiJFUzI1NiJ9." + base64.RawStdEncoding.EncodeToString([]byte(`{"sub":"u>>>","cnf":{"jkt":"a??"}}`)) + ".c2ln"
	for _, tok := range []string{dup, std} {
		if !cnfAmbiguous(tok) {
			t.Errorf("%.40q: cnf ilegível não marcado", tok)
		}
	}
	if cnfAmbiguous(unsignedJWT(`{"sub":"user-1"}`)) || cnfAmbiguous(unsignedJWT(`{"sub":"user-1","cnf":{"jkt":"a"}}`)) {
		t.Error("token sem cnf, ou com cnf legível, marcado como ambíguo")
	}
	for _, mode := range []string{"monitor", "off"} {
		for _, where := range []string{"authorization", "cookie", "x-access-token"} {
			h, r, _ := boundTokenMode(t, mode)
			r["path"] = "/v1/accounts"
			switch where {
			case "authorization":
				r["headers"] = map[string]any{"authorization": []any{"DPoP " + dup}}
			case "cookie":
				r["headers"] = map[string]any{"cookie": []any{"t=" + dup}}
			default:
				r["headers"] = map[string]any{where: []any{dup}}
			}
			if d := h.gate.Check(request(h, r)); d.Forward {
				t.Errorf("%s %s: token com cnf repetido passou (%s %s)", mode, where, d.Kind, d.Reason)
			}
		}
	}
}
