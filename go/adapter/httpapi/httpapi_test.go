// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/gate"
)

type fakeGate struct {
	d    gate.Decision
	err  error
	seen *gate.CheckRequest
}

func (f *fakeGate) Check(r *gate.CheckRequest) (gate.Decision, error) {
	f.seen = r
	return f.d, f.err
}

var allow = gate.Decision{Forward: true, Kind: "allow", Status: 200, Mode: "enforce", RouteID: "accounts",
	Set: map[string]string{"possessio-context": "eyJ.ok.sig"}, Remove: []string{"possessio-context", "x-possessio-user"}}

var denyProof = gate.Decision{Kind: "deny", Status: 401, Reason: "proof.MISSING", Mode: "monitor", RouteID: "accounts",
	ResponseHeaders: map[string]string{"www-authenticate": `DPoP error="invalid_token", algs="ES256"`}, Body: `{"error":"invalid_token"}`}

var unavailable = gate.Decision{Kind: "deny", Status: 503, Reason: "unavailable.REPLAY", Mode: "enforce", RouteID: "accounts",
	ResponseHeaders: map[string]string{"retry-after": "5"}, Body: `{"error":"temporarily_unavailable","reason":"unavailable.REPLAY"}`}

// servidor sobre loopback, com o chamador de loopback "edge" declarado como borda
func server(f *fakeGate, edge bool) *httptest.Server {
	s := &Server{Adapter: &core.Adapter{Gate: f, CertificateHeader: "x-client-cert"},
		Callers: core.Callers{Edge: map[string]bool{"edge": edge}, Loopback: "edge"}}
	return httptest.NewServer(s.Handler())
}

func do(t *testing.T, method, url, body string, h map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	for k, v := range h {
		if strings.EqualFold(k, "host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func readBody(r *http.Response) string {
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	return string(b)
}

const checkBody = `{"requestId":"r1","method":"POST","path":"/v1/accounts?page=2","authority":"api.example.com",
"headers":{"authorization":["DPoP tok"],"dpop":["proof"],"possessio-context":["eyJ.forjado"],"X-Possessio-User":["admin"],
"x-forwarded-client-cert":["Hash=` + "ff" + `"]},"body":"eyJhbW91bnQiOjF9"}`

func TestCheckAPIRoundTripDoesNotDecide(t *testing.T) {
	for _, d := range []gate.Decision{allow, denyProof, unavailable} {
		f := &fakeGate{d: d}
		srv := server(f, true)
		resp := do(t, "POST", srv.URL+"/v1/check", checkBody, nil)
		raw := readBody(resp)
		srv.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%d %s", resp.StatusCode, raw)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatal(err)
		}
		if out["decision"] != d.Kind || int(out["status"].(float64)) != d.Status || out["mode"] != d.Mode || out["route"] != d.RouteID {
			t.Errorf("veredito trocado: %v", out)
		}
		if d.Reason != "" && out["reason"] != d.Reason {
			t.Errorf("motivo %v", out["reason"])
		}
		resp2 := out["response"].(map[string]any)
		if d.Body != "" && resp2["body"] != d.Body {
			t.Errorf("corpo %v", resp2["body"])
		}
		set := out["upstream"].(map[string]any)["set"].(map[string]any)
		if d.Forward != (set["possessio-context"] != nil) {
			t.Errorf("set %v", set)
		}
		if f.seen.Method != "POST" || f.seen.RawPath != "/v1/accounts?page=2" || string(f.seen.Body) != `{"amount":1}` || !f.seen.BodySeen {
			t.Errorf("pedido traduzido %+v", f.seen)
		}
		if _, ok := f.seen.Headers["possessio-context"]; ok {
			t.Error("asserção forjada chegou ao gate")
		}
		if _, ok := f.seen.Headers["x-possessio-user"]; ok {
			t.Error("x-possessio-user forjado chegou ao gate")
		}
	}
}

// Sensedia/Kong: com "tls", o XFCC dentro de headers é do cliente e não chega ao gate, mesmo de chamador de borda.
// Fonte xfcc (adaptador opcional): só nela o hash sozinho é levado ao gate.
func TestCheckAPITLSFieldReplacesClientXfcc(t *testing.T) {
	f := &fakeGate{d: denyProof}
	s := &Server{Adapter: &core.Adapter{Gate: f, CertificateSource: "xfcc", CertificateHeader: "x-client-cert"},
		Callers: core.Callers{Edge: map[string]bool{"edge": true}, Loopback: "edge"}}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	body := `{"method":"GET","path":"/v1/accounts","headers":{"x-forwarded-client-cert":["Hash=` + strings.Repeat("0", 64) +
		`"],"x-client-cert":["x"]},"tls":{"clientCertSha256":"` + strings.Repeat("a", 64) + `"}}`
	readBody(do(t, "POST", srv.URL+"/v1/check", body, nil))
	if got := f.seen.Headers[core.XFCC]; len(got) != 1 || got[0] != "Hash="+strings.Repeat("a", 64) {
		t.Fatal(got)
	}
	if _, ok := f.seen.Headers["x-client-cert"]; ok {
		t.Fatal("cabeçalho de certificado do cliente chegou ao gate")
	}
}

// Chamador que não é borda: XFCC fora, e o veredito do gate não muda por isso.
func TestCheckAPINonEdgeCallerLosesCertificateIdentity(t *testing.T) {
	f := &fakeGate{d: denyProof}
	srv := server(f, false)
	defer srv.Close()
	readBody(do(t, "POST", srv.URL+"/v1/check", checkBody, nil))
	if f.seen.EdgeCaller {
		t.Fatal("borda")
	}
	if _, ok := f.seen.Headers[core.XFCC]; ok {
		t.Fatal("XFCC de chamador sem borda chegou ao gate")
	}
}

func TestCheckAPIRejectsMalformedAndOtherMethods(t *testing.T) {
	f := &fakeGate{d: allow}
	srv := server(f, true)
	defer srv.Close()
	for _, b := range []string{``, `[]`, `{"method":"GET"}`, `{"method":"GET","path":"x"}`, `{"method":"GET","path":"/","headers":{"a":"b"}}`,
		`{"method":"GET","path":"/","method":"POST"}`, `{"method":"GET","path":"/","body":"***"}`, `{"method":"GET","path":"/","tls":"x"}`} {
		if r := do(t, "POST", srv.URL+"/v1/check", b, nil); r.StatusCode != 400 {
			t.Errorf("%s: %d", b, r.StatusCode)
		}
	}
	if r := do(t, "GET", srv.URL+"/v1/check", "", nil); r.StatusCode != 405 {
		t.Fatal(r.StatusCode)
	}
	if f.seen != nil {
		t.Fatal("pedido malformado chegou ao gate")
	}
}

// Erro de transporte do gate: recusa 503, sem modo inventado.
func TestCheckAPIGateErrorFailsClosed(t *testing.T) {
	f := &fakeGate{err: errors.New("timeout")}
	srv := server(f, true)
	defer srv.Close()
	raw := readBody(do(t, "POST", srv.URL+"/v1/check", checkBody, nil))
	if !strings.Contains(raw, `"decision":"deny"`) || !strings.Contains(raw, `"status":503`) || !strings.Contains(raw, `"mode":null`) {
		t.Fatal(raw)
	}
}

// ---------------------------------------------------------------- Envoy http_service

func TestAuthzAllowSetsAndRemoves(t *testing.T) {
	f := &fakeGate{d: allow}
	srv := server(f, true)
	defer srv.Close()
	r := do(t, "POST", srv.URL+"/v1/authz/v1/accounts?page=2", "", map[string]string{"host": "api.example.com",
		"authorization": "DPoP tok", "possessio-context": "forjado", "x-possessio-tenant": "x", "x-request-id": "rid-7"})
	readBody(r)
	if r.StatusCode != 200 || r.Header.Get("possessio-context") != "eyJ.ok.sig" {
		t.Fatal(r.StatusCode, r.Header)
	}
	rm := r.Header.Get("x-envoy-auth-headers-to-remove")
	if strings.Contains(rm, "possessio-context") || !strings.Contains(rm, "x-possessio-tenant") || !strings.Contains(rm, "x-possessio-user") {
		t.Fatal(rm)
	}
	if f.seen.RawPath != "/v1/accounts?page=2" || f.seen.Method != "POST" || f.seen.Authority != "api.example.com" || f.seen.RequestID != "rid-7" {
		t.Fatal(f.seen)
	}
}

func TestAuthzDenyReturnsGateStatusUnchanged(t *testing.T) {
	for _, d := range []gate.Decision{denyProof, unavailable} {
		f := &fakeGate{d: d}
		srv := server(f, true)
		r := do(t, "GET", srv.URL+"/v1/authz/v1/accounts", "", nil)
		body := readBody(r)
		srv.Close()
		if r.StatusCode != d.Status || body != d.Body {
			t.Fatal(r.StatusCode, body)
		}
		for k, v := range d.ResponseHeaders {
			if r.Header.Get(k) != v {
				t.Fatal(k, r.Header)
			}
		}
		if r.Header.Get("possessio-context") != "" {
			t.Fatal("recusa com asserção")
		}
	}
}

// ---------------------------------------------------------------- nginx auth_request

func nginxHeaders(extra map[string]string) map[string]string {
	h := map[string]string{OriginalURI: "/v1/accounts?page=2", OriginalMethod: "PUT", OriginalHost: "api.example.com",
		"authorization": "DPoP tok", "dpop": "p"}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

func TestAuthRequestAllow(t *testing.T) {
	f := &fakeGate{d: allow}
	srv := server(f, true)
	defer srv.Close()
	r := do(t, "GET", srv.URL+"/v1/auth-request", "", nginxHeaders(map[string]string{"possessio-context": "forjado"}))
	readBody(r)
	if r.StatusCode != 200 || r.Header.Get("possessio-context") != "eyJ.ok.sig" || r.Header.Get(StatusHeader) != "200" {
		t.Fatal(r.StatusCode, r.Header)
	}
	if f.seen.Method != "PUT" || f.seen.RawPath != "/v1/accounts?page=2" || f.seen.Authority != "api.example.com" {
		t.Fatal(f.seen)
	}
	for _, h := range []string{OriginalURI, OriginalMethod, OriginalHost, "possessio-context"} {
		if _, ok := f.seen.Headers[h]; ok {
			t.Fatal(h, "chegou ao gate")
		}
	}
}

// O nginx só entende 401 e 403 de um auth_request; o status real (503, 404 de uma extensão) segue em
// possessio-status, com o corpo em possessio-body, e o snippet o devolve sem mudar.
func TestAuthRequestDenyCarriesRealStatus(t *testing.T) {
	for _, c := range []struct {
		d     gate.Decision
		nginx int
	}{{denyProof, 401}, {unavailable, 403}, {gate.Decision{Kind: "deny", Status: 403, Reason: "binding.X", Mode: "enforce", Body: `{"error":"forbidden"}`}, 403},
		{gate.Decision{Kind: "deny", Status: 404, Reason: "guard.NOT_FOUND", Mode: "enforce"}, 403}} {
		f := &fakeGate{d: c.d}
		srv := server(f, true)
		r := do(t, "GET", srv.URL+"/v1/auth-request", "", nginxHeaders(nil))
		readBody(r)
		srv.Close()
		if r.StatusCode != c.nginx || r.Header.Get(StatusHeader) != strconv.Itoa(c.d.Status) || r.Header.Get(BodyHeader) != c.d.Body {
			t.Fatal(c.d.Reason, r.StatusCode, r.Header)
		}
		for k, v := range c.d.ResponseHeaders {
			if r.Header.Get(k) != v {
				t.Fatal(k)
			}
		}
	}
}

func TestAuthRequestWithoutOriginalURIIsMalformed(t *testing.T) {
	f := &fakeGate{d: allow}
	srv := server(f, true)
	defer srv.Close()
	if r := do(t, "GET", srv.URL+"/v1/auth-request", "", nil); r.StatusCode != 400 || f.seen != nil {
		t.Fatal(r.StatusCode)
	}
}

// ---------------------------------------------------------------- re-onboarding (S-0018)

var respond = gate.Decision{Kind: "respond", Status: 303, Mode: "enforce", RouteID: "legacy", Body: "<p>ok</p>",
	ResponseHeaders: map[string]string{"content-type": "text/html; charset=utf-8", "location": "/.possessio/passkey"},
	ResponseCookies: []string{"a=1; Path=/", "b=2; Path=/"}}

// http_service: o gate responde com HTML e cada Set-Cookie no seu cabeçalho; o corpo do cliente chega ao gate.
func TestAuthzRespondKeepsContentTypeCookiesAndSeesBody(t *testing.T) {
	f := &fakeGate{d: respond}
	srv := server(f, true)
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/v1/authz/login", strings.NewReader("username=a&password=b"))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(r)
	if r.StatusCode != 303 || body != "<p>ok</p>" || r.Header.Get("content-type") != "text/html; charset=utf-8" ||
		r.Header.Get("location") != "/.possessio/passkey" || len(r.Header.Values("set-cookie")) != 2 {
		t.Fatal(r.StatusCode, r.Header, body)
	}
	if !f.seen.BodySeen || string(f.seen.Body) != "username=a&password=b" {
		t.Fatalf("corpo no gate: %+v", f.seen)
	}
	// corpo parcial (allow_partial_message) não conta como visto
	req, _ = http.NewRequest("POST", srv.URL+"/v1/authz/login", strings.NewReader("username=a"))
	req.Header.Set("x-envoy-auth-partial-body", "true")
	r, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	readBody(r)
	if f.seen.BodySeen || f.seen.Headers["x-envoy-auth-partial-body"] != nil {
		t.Fatalf("corpo parcial: %+v", f.seen)
	}
	// na passagem, os cookies também vão ao cliente
	f.d = gate.Decision{Forward: true, Kind: "allow", Status: 200, Set: map[string]string{"possessio-context": "x"}, ResponseCookies: []string{"c=3"}}
	r = do(t, "GET", srv.URL+"/v1/authz/account", "", nil)
	readBody(r)
	if r.StatusCode != 200 || len(r.Header.Values("set-cookie")) != 1 {
		t.Fatal(r.StatusCode, r.Header)
	}
}

// /v1/check: os cookies vão numa lista à parte, só quando existem (o formato dos outros vereditos não muda).
func TestCheckAPICookiesOnlyWhenPresent(t *testing.T) {
	if s := CheckJSON(core.Apply(allow, nil)); strings.Contains(s, "cookies") {
		t.Fatal(s)
	}
	s := CheckJSON(core.Apply(respond, nil))
	var out struct {
		Response struct{ Cookies []string }
	}
	if err := json.Unmarshal([]byte(s), &out); err != nil || len(out.Response.Cookies) != 2 || out.Response.Cookies[1] != "b=2; Path=/" {
		t.Fatal(s, err)
	}
}

// nginx auth_request não leva o corpo nem mais de um Set-Cookie: a resposta do re-onboarding falha fechada.
func TestAuthRequestRefusesReonboardAnswer(t *testing.T) {
	f := &fakeGate{d: respond}
	srv := server(f, true)
	defer srv.Close()
	r := do(t, "GET", srv.URL+"/v1/auth-request", "", nginxHeaders(nil))
	readBody(r)
	if r.StatusCode != 403 || r.Header.Get(StatusHeader) != "503" || !strings.Contains(r.Header.Get(BodyHeader), "unavailable.REONBOARD_ADAPTER") ||
		r.Header.Get("set-cookie") != "" {
		t.Fatal(r.StatusCode, r.Header)
	}
}
