// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Revisão 3: cada teste compara o pedido "plano" (recusado) com uma variante que o backend lê igual.

func r3Mode(t *testing.T, id, mode string, down ...string) (*harness, map[string]any) {
	t.Helper()
	c, r := caseByID(t, id)
	mon, _ := caseByID(t, "monitor-device-unknown")
	route := c["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)
	for _, k := range []string{"mode", "owner", "setAt", "expiresAt", "changedBy"} {
		route[k] = mon["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)[k]
	}
	route["mode"] = mode
	if len(down) > 0 {
		var l []any
		for _, d := range down {
			l = append(l, d)
		}
		c["fixture"].(map[string]any)["down"] = l
	}
	h, err := newHarness(t, c)
	if err != nil {
		t.Fatal(err)
	}
	return h, r
}

// F1. Um "%zz" em qualquer lugar do mesmo valor faz url.QueryUnescape falhar no valor inteiro, e a varredura
// decodificada não roda. O token com "." escrito como %2E não casa a forma de JWT crua. PHP ($_COOKIE, $_GET),
// Express (cookie-parser, qs) e Go url.ParseQuery decodificam cada par em separado e entregam o token inteiro.
func TestHiddenPercentPoisonHidesBoundToken(t *testing.T) {
	enc := func(tok string) string { return strings.ReplaceAll(tok, ".", "%2E") }
	for _, mode := range []string{"monitor", "off"} {
		// controle: o mesmo token cru no cookie é recusado
		h, r, tok := boundTokenMode(t, mode)
		r["path"] = "/v1/accounts"
		r["headers"] = map[string]any{"cookie": []any{"a=1; s=" + tok}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle cookie passou", mode)
		}
		r["headers"] = map[string]any{"cookie": []any{"a=1; s=" + enc(tok)}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle cookie %%2E passou", mode)
		}
		r["headers"] = map[string]any{"cookie": []any{"a=%zz; s=" + enc(tok)}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s cookie a=%%zz; s=<token com %%2E>: passou (%s %s), o cru é recusado", mode, d.Kind, d.Reason)
		}
		r["headers"] = map[string]any{}
		r["path"] = "/v1/accounts?a=%zz&t=" + enc(tok)
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s query ?a=%%zz&t=<token com %%2E>: passou (%s %s)", mode, d.Kind, d.Reason)
		}
	}
	// enforce: o atacante traz a própria credencial DPoP válida e o token vinculado da vítima num cookie
	victim := unsignedJWT(`{"sub":"victim","cnf":{"jkt":"victim-key"}}`)
	h, r, _ := boundTokenMode(t, "enforce")
	r["headers"].(map[string]any)["cookie"] = []any{"s=" + victim}
	if d := h.gate.Check(request(h, r)); d.Forward {
		t.Fatalf("enforce controle passou")
	}
	h, r, _ = boundTokenMode(t, "enforce")
	r["headers"].(map[string]any)["cookie"] = []any{"a=%zz; s=" + enc(victim)}
	if d := h.gate.Check(request(h, r)); d.Forward {
		t.Errorf("enforce: token vinculado da vítima no cookie envenenado passou (%s %s)", d.Kind, d.Reason)
	}
}

// F2. Token no corpo (RFC 6750 §2.2; Spring DefaultBearerTokenResolver com allowFormEncodedBodyParameter;
// Laravel TokenGuard input('api_token'); Express req.body.access_token). O gate não olha o corpo, nem quando
// BodySeen é true, nem trata BodySeen false como "não sei".
func TestHiddenBoundTokenInBodyIsIgnored(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		h, r, tok := boundTokenMode(t, mode)
		r["path"] = "/v1/accounts?access_token=" + tok
		r["headers"] = map[string]any{}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle query passou", mode)
		}
		r["path"] = "/v1/accounts"
		r["method"] = "POST"
		r["headers"] = map[string]any{"content-type": []any{"application/x-www-form-urlencoded"}}
		req := request(h, r)
		req.Body, req.BodySeen = []byte("access_token="+tok), true
		if d := h.gate.Check(req); d.Forward {
			t.Errorf("%s corpo access_token=<vinculado>: passou (%s %s), na query é recusado", mode, d.Kind, d.Reason)
		}
	}
}

// F3. Rails authenticate_with_http_token lê "Authorization: Token token=\"<jwt>\"". O gate classifica como
// credentialOther e não manda o sub ao cadastro: o usuário com aparelho passa em monitor/off.
func TestHiddenRailsTokenParamsHideDeviceUser(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		h, r := r3Mode(t, "monitor-user-with-device-as-bearer", mode)
		tok := strings.SplitN(header(r, "authorization"), " ", 2)[1]
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle Bearer passou", mode)
		}
		r["headers"] = map[string]any{"authorization": []any{"Token " + tok}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle Token <jwt> passou", mode)
		}
		r["headers"] = map[string]any{"authorization": []any{`Token token="` + tok + `"`}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s Token token=\"<jwt do usuário com aparelho>\": passou (%s %s)", mode, d.Kind, d.Reason)
		}
	}
}

// F4. O token vinculado como senha do Basic (muitas APIs aceitam token como senha do Basic). O gate lê
// "Basic <b64>" como um token68 de esquema não aceito e não olha dentro.
func TestHiddenBasicPasswordHidesBoundToken(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		h, r, tok := boundTokenMode(t, mode)
		r["path"] = "/v1/accounts"
		r["headers"] = map[string]any{"authorization": []any{"Bearer " + tok}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle Bearer passou", mode)
		}
		r["headers"] = map[string]any{"authorization": []any{"Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+tok))}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s Basic x:<vinculado>: passou (%s %s)", mode, d.Kind, d.Reason)
		}
	}
}

// F5. Cookie JSON do Express cookie-parser ("j:" + JSON): o "." escrito \u002e (ou o token inteiro com escapes)
// some da forma de JWT; JSON.parse devolve o token.
func TestHiddenJSONEscapedTokenInCookie(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		h, r, tok := boundTokenMode(t, mode)
		r["path"] = "/v1/accounts"
		r["headers"] = map[string]any{"cookie": []any{`auth=j:{"t":"` + tok + `"}`}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle passou", mode)
		}
		esc := strings.ReplaceAll(tok, ".", `\u002e`)
		r["headers"] = map[string]any{"cookie": []any{`auth=j:{"t":"` + esc + `"}`}}
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s cookie j:{\"t\":\"<token com \\u002e>\"}: passou (%s %s)", mode, d.Kind, d.Reason)
		}
	}
}

// F6. O "#" na query corta a varredura; o "#" não é recusado depois do "?". Go net/http (ParseRequestURI)
// e PHP deixam o "#" dentro da query e leem o parâmetro seguinte.
func TestHiddenFragmentInQueryHidesBoundToken(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		h, r, tok := boundTokenMode(t, mode)
		r["headers"] = map[string]any{}
		r["path"] = "/v1/accounts?x=1&t=" + tok
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Fatalf("%s controle passou", mode)
		}
		r["path"] = "/v1/accounts?x=1#&t=" + tok
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s ?x=1#&t=<vinculado>: passou (%s %s)", mode, d.Kind, d.Reason)
		}
		r["path"] = "/v1/accounts?x=1#&access_token=x"
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("%s ?x=1#&access_token=x: passou (%s %s)", mode, d.Kind, d.Reason)
		}
	}
}

// F7. Aparelho cadastrado (vínculo pelo cadastro, token sem cnf) em off com o cache de replay fora: o gate não
// sabe se o proof é replay e deixa passar. Com o cache no ar, o replay do mesmo pedido é recusado. A exceção do
// mantenedor cobre só token com cnf e a própria prova.
func TestHiddenReplayDownOffRegisteredDevice(t *testing.T) {
	h, r := r3Mode(t, "device-ok", "off")
	if d := h.gate.Check(request(h, r)); !d.Forward {
		t.Fatalf("controle primeiro uso: %s %s", d.Kind, d.Reason)
	}
	if d := h.gate.Check(request(h, r)); d.Forward {
		t.Fatalf("controle replay com cache no ar passou: %s %s", d.Kind, d.Reason)
	}
	h, r = r3Mode(t, "device-ok", "off", "replay")
	for i := 0; i < 2; i++ {
		if d := h.gate.Check(request(h, r)); d.Forward {
			t.Errorf("uso %d com cache de replay fora: passou (%s %s); token sem cnf, vínculo só pelo cadastro", i+1, d.Kind, d.Reason)
		}
	}
}

// R1 (regressão). cnfAmbiguous procura "cnf" sem caixa no payload inteiro: qualquer claim aleatória (jti, nonce,
// at_hash) com "cNf" torna um token ao portador "vinculado". Bearer comum em monitor/off é recusado, e um
// id_token/JWT de terceiros num cookie derruba o pedido em todo modo.
func TestHiddenRegressionRandomCnfSubstring(t *testing.T) {
	plain := unsignedJWT(`{"sub":"user-2","jti":"aB9xQ"}`)
	odd := unsignedJWT(`{"sub":"user-2","jti":"aBcNfQ"}`)
	for _, mode := range []string{"monitor", "off"} {
		for _, where := range []string{"authorization", "cookie"} {
			h, r, _ := boundTokenMode(t, mode)
			r["path"] = "/v1/accounts"
			set := func(tok string) {
				if where == "authorization" {
					r["headers"] = map[string]any{"authorization": []any{"Bearer " + tok}}
				} else {
					r["headers"] = map[string]any{"cookie": []any{"id_token=" + tok}}
				}
			}
			set(plain)
			if d := h.gate.Check(request(h, r)); !d.Forward {
				t.Fatalf("%s %s controle recusado: %s", mode, where, d.Reason)
			}
			set(odd)
			if d := h.gate.Check(request(h, r)); !d.Forward {
				t.Errorf("%s %s jti com \"cNf\": recusado (%s %s), token sem cnf", mode, where, d.Kind, d.Reason)
			}
		}
	}
}

// Decisão do mantenedor (2026-12-07): formulário ou JSON que não chegou inteiro ao gate não passa em monitor nem
// em off; o mesmo pedido com o corpo visto e limpo passa.
func TestBodyNotInspectedIsRefusedInRelaxedModes(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		for _, ct := range []string{"application/x-www-form-urlencoded", "application/json", ""} {
			h, r, _ := boundTokenMode(t, mode)
			r["path"], r["method"] = "/v1/accounts", "POST"
			hs := map[string]any{"content-length": []any{"12"}}
			if ct != "" {
				hs["content-type"] = []any{ct}
			}
			r["headers"] = hs
			if d := h.gate.Check(request(h, r)); d.Forward || d.Reason != "request.BODY_NOT_INSPECTED" {
				t.Errorf("%s %q: corpo não visto passou (%s %s)", mode, ct, d.Kind, d.Reason)
			}
			req := request(h, r)
			req.Body, req.BodySeen = []byte(`{"amount":1}`), true
			if d := h.gate.Check(req); !d.Forward {
				t.Errorf("%s %q: corpo visto e limpo recusado (%s %s)", mode, ct, d.Kind, d.Reason)
			}
		}
	}
}
