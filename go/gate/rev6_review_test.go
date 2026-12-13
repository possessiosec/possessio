// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

// Revisão 6 (independente, adversarial). Cada teste FALHA enquanto o achado existir. Reusa r4fix/r4, bare, withBody
// (hidden_token_more_test.go) e proofFor (rev5_review_test.go).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// r6 é o r4 com rotas próprias (todas em enforce salvo "mode" na rota).
func r6(t *testing.T, routes ...map[string]any) *r4fix {
	t.Helper()
	f := &r4fix{now: time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)}
	f.idp, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.dev, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.atk, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := pubJWK(f.idp)
	jwk["kid"], jwk["use"], jwk["alg"] = "idp-1", "sig", "ES256"
	rs := []any{}
	for _, r := range routes {
		if r["mode"] != nil {
			r["owner"], r["setAt"], r["expiresAt"], r["changedBy"] = "team", "2027-01-14T08:00:00Z", "2027-01-28T08:00:00Z", "maintainer@example.com"
		}
		rs = append(rs, r)
	}
	raw, _ := json.Marshal(map[string]any{
		"gate":          map[string]any{"issuer": "https://gate.example.com"},
		"token":         map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwks": map[string]any{"keys": []any{jwk}}},
		"defaultOrigin": chOrigin,
		"routes":        rs,
	})
	cfg, err := ParseConfig(string(raw), f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return f.now }
	jkt, _ := server.Thumbprint(pubJWK(f.dev))
	f.devs = &MemoryRegistry{Devices: []*server.DeviceRecord{{DeviceID: "d1", Subject: "user-1", RegisteredJKTs: []string{jkt}, Active: true}}}
	f.reg = &countingRegistry{inner: f.devs}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.g = NewWith(cfg, clock, server.NewMemoryReplayCache(clock), f.reg, server.AssertionKey{Kid: "k", Priv: priv},
		Options{Observer: NewObserver(f.reg, 16)})
	return f
}

// R6-1 (regressão, alta). methodOverrides marca "ambíguo" todo corpo cujo texto contém "_method" sem um valor de
// _method legível, e o gate recusa com route.METHOD_OVERRIDE em TODOS os modos, antes de qualquer outra regra.
// "payment_method", "shipping_method", "auth_method" contêm "_method": um checkout JSON ou formulário comum, com
// credencial válida em enforce, é recusado com 400. Também um upload de texto/código que mencione "_method".
func TestRev6PaymentMethodFieldRefusedAsMethodOverride(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		cases := []struct{ ct, body string }{
			{"application/json", `{"amount":1000,"payment_method":"card"}`},
			{"application/x-www-form-urlencoded", "amount=1000&shipping_method=express"},
			{"text/plain", "see the _method parameter in the docs"},
			{"multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"routes.rb\"\r\n\r\n# Rails reads params[:_method]\r\n--b--\r\n"},
		}
		if d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/checkout"), "application/json", []byte(`{"amount":1000,"card":"x"}`))); !d.Forward {
			t.Fatalf("%s controle: JSON sem _method recusado: %q", mode, d.Reason)
		}
		for _, c := range cases {
			d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/checkout"), c.ct, []byte(c.body)))
			if !d.Forward {
				t.Errorf("%s POST %s %q (pedido legítimo): recusado (%d %q)", mode, c.ct, c.body, d.Status, d.Reason)
			}
		}
	}
}

// overrideRoutes: DELETE em enforce, GET/POST da mesma URL em off (como o R5-5).
func overrideRoutes() []map[string]any {
	return []map[string]any{
		{"id": "delete", "match": "/v1/items/**", "methods": []any{"DELETE"}, "backend": "items", "require": "dpop"},
		{"id": "items", "match": "/v1/items/**", "methods": []any{"GET", "POST"}, "backend": "items", "require": "dpop", "mode": "off"},
	}
}

// R6-2 (média). PHP troca "." e "[" sem par por "_" nos nomes de variáveis de $_POST e $_GET
// (php_register_variable_ex): ".method=DELETE" e "[method=DELETE" chegam ao Laravel/Symfony como $_POST["_method"]
// e o método vira DELETE (Request::getMethod com override ligado; Laravel o liga). methodOverrides só compara o nome
// com "_method" (accessTokenName já trata esses nomes do PHP para access_token, mas o override não), e o texto nem
// contém "_method", então nem a marca de "ambíguo" dispara: o DELETE da rota em enforce passa pela rota em off.
func TestRev6PHPMangledMethodOverrideName(t *testing.T) {
	f := r6(t, overrideRoutes()...)
	if d := f.g.Check(withBody(bare("POST", "/v1/items/7"), "application/x-www-form-urlencoded", []byte("_method=DELETE"))); d.Forward {
		t.Fatalf("controle _method=DELETE passou")
	}
	for _, body := range []string{".method=DELETE", "[method=DELETE", "%2Emethod=DELETE"} {
		if d := f.g.Check(withBody(bare("POST", "/v1/items/7"), "application/x-www-form-urlencoded", []byte(body))); d.Forward {
			t.Errorf("POST form %q (PHP lê $_POST[\"_method\"]=DELETE): passou pela rota %s/%s (%s)", body, d.RouteID, d.Mode, d.Kind)
		}
	}
	if d := f.g.Check(bare("POST", "/v1/items/7?.method=DELETE")); d.Forward {
		t.Errorf("POST ?.method=DELETE (Symfony lê query _method): passou pela rota %s/%s (%s)", d.RouteID, d.Mode, d.Kind)
	}
}

// R6-3 (média). _method depois dos 64 KiB que a borda manda. methodOverrides só vê o corpo recebido e "não achei"
// vale como "não há": um usuário com a própria credencial DPoP válida, sem aparelho, faz POST pela rota "dpop" com
// _method=DELETE no fim de um formulário grande, e o backend (Rack::MethodOverride, Laravel) executa o DELETE da
// rota "dpop+device", que ele não passaria. Em enforce o corpo parcial é ignorado; o override não deveria ser.
func TestRev6PartialBodyHidesMethodOverrideInEnforce(t *testing.T) {
	f := r6(t,
		map[string]any{"id": "delete", "match": "/v1/items/**", "methods": []any{"DELETE"}, "backend": "items", "require": "dpop+device"},
		map[string]any{"id": "items", "match": "/v1/items/**", "methods": []any{"GET", "POST"}, "backend": "items", "require": "dpop"},
	)
	if d := f.g.Check(f.own("DELETE", "/v1/items/7")); d.Forward {
		t.Fatalf("controle: DELETE direto do usuário sem aparelho passou (%s %q)", d.Kind, d.Reason)
	}
	form := []byte("note=" + strings.Repeat("a", 70_000) + "&_method=DELETE")
	if d := f.g.Check(withBody(f.own("POST", "/v1/items/7"), "application/x-www-form-urlencoded", form)); d.Forward {
		t.Fatalf("controle: corpo inteiro com _method=DELETE passou")
	}
	r := withBody(f.own("POST", "/v1/items/7"), "application/x-www-form-urlencoded", form)
	r.Body, r.BodySeen = form[:65536], false
	if d := f.g.Check(r); d.Forward {
		t.Errorf("enforce, POST rota dpop, corpo parcial com _method=DELETE depois de 64 KiB: passou (%s %q); o backend executa o DELETE da rota dpop+device", d.Kind, d.Reason)
	}
}

// R6-4 (alta). Cookie em pedaços com valor entre aspas. cookieChunks junta os valores sem tirar as aspas
// (`"hdr.payl""oad.sig"`): o '"' no meio corta a sequência base64 e o JWT nunca aparece. O leitor real tira as
// aspas antes de juntar (@supabase/ssr lê com o pacote cookie, que remove o DQUOTE de volta; Go net/http também).
func TestRev6QuotedChunkedCookieHidesBoundToken(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		cut := len(victim) / 2
		if strings.Count(victim[:cut], ".") != 1 || strings.Count(victim[cut:], ".") != 1 {
			t.Fatalf("o corte deveria cair no payload")
		}
		ctl := f.base(mode, "GET", "/v1/files/x")
		ctl.Headers["cookie"] = []string{"sb-at.0=" + victim[:cut] + "; sb-at.1=" + victim[cut:]}
		if d := f.g.Check(ctl); d.Forward {
			t.Fatalf("%s controle (pedaços sem aspas) passou", mode)
		}
		r := f.base(mode, "GET", "/v1/files/x")
		r.Headers["cookie"] = []string{`sb-at.0="` + victim[:cut] + `"; sb-at.1="` + victim[cut:] + `"`}
		if d := f.g.Check(r); d.Forward {
			t.Errorf("%s cookie em pedaços entre aspas com o token cnf da vítima: passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}

// ebcdic037 codifica em IBM037 (EBCDIC) os caracteres de um JWT e de "access_token", percent-codificados.
func ebcdic037(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		var e byte
		switch {
		case c >= 'a' && c <= 'i':
			e = 0x81 + c - 'a'
		case c >= 'j' && c <= 'r':
			e = 0x91 + c - 'j'
		case c >= 's' && c <= 'z':
			e = 0xA2 + c - 's'
		case c >= 'A' && c <= 'I':
			e = 0xC1 + c - 'A'
		case c >= 'J' && c <= 'R':
			e = 0xD1 + c - 'J'
		case c >= 'S' && c <= 'Z':
			e = 0xE2 + c - 'S'
		case c >= '0' && c <= '9':
			e = 0xF0 + c - '0'
		case c == '-':
			e = 0x60
		case c == '_':
			e = 0x6D
		case c == '.':
			e = 0x4B
		default:
			panic("ebcdic037: " + string(c))
		}
		fmt.Fprintf(&b, "%%%02X", e)
	}
	return b.String()
}

// R6-5 (média; comportamento do backend tirado de pesquisa publicada, não executado aqui). Formulário com
// charset=ibm037 (EBCDIC). O servlet do Tomcat separa o corpo nos bytes ASCII "&" e "=", percent-decodifica e
// decodifica nome e valor com o charset do Content-Type (getParameter; Spring Security com
// allowFormEncodedBodyParameter lê access_token dali); IIS/ASP.NET faz o mesmo com Request.Form (técnica de evasão
// de WAF conhecida, IBM037/IBM500). O gate não conhece charset nenhum além de UTF-16/32/7: depois do
// percent-decode só vê bytes EBCDIC, sem JWT nem o nome access_token, e o corpo inteiro conta como inspecionado.
func TestRev6EBCDICFormBodyHidesBoundToken(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		victim := f.tok("user-1", f.dev)
		if d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/upload"), "application/x-www-form-urlencoded", []byte("access_token="+victim))); d.Forward {
			t.Fatalf("%s controle form utf-8 passou", mode)
		}
		body := []byte(ebcdic037("access_token") + "=" + ebcdic037(victim))
		d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/upload"), "application/x-www-form-urlencoded; charset=ibm037", body))
		if d.Forward {
			t.Errorf("%s POST form charset=ibm037 access_token=<cnf vítima em EBCDIC>: passou (%s %q)", mode, d.Kind, d.Reason)
		}
	}
}
