// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package redact

import (
	"encoding/base64"
	"strings"
	"testing"
)

// NT-08 (BK-N33)
func TestNT08SecretsAreRedactedNamesKept(t *testing.T) {
	// cabeçalho do JWT montado (base64url de {"alg":"ES256"}): o teste precisa da forma, não de um literal com cara
	// de credencial no código, que o gitleaks trataria como segredo
	jwtHead := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	cases := []struct{ in, mustKeep, mustDrop string }{
		{`Authorization: Bearer abc.def-123`, "Authorization:", "abc.def-123"},
		{`authorization="Basic dXNlcjpwYXNz"`, "authorization=", "dXNlcjpwYXNz"},
		{`"GET /login?user=ana&password=hunter2&x=1 HTTP/1.1" 200`, "password=", "hunter2"},
		{`GET /cb?code=SplxlOBeZQQYbYS6WxSbIA&state=ok`, "code=", "SplxlOBeZQQYbYS6WxSbIA"},
		{`cookie: SESSIONID=8f1a9; theme=dark`, "cookie:", "8f1a9"},
		{`x-api-key: k-777`, "x-api-key:", "k-777"},
		{"token " + jwtHead + ".eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl seen", "token", jwtHead},
		{`card 4111 1111 1111 1111 paid`, "card", "4111 1111 1111 1111"},
		{`card=4111111111111111`, "card=", "4111111111111111"},
		{`cpf 529.982.247-25 ok`, "cpf", "529.982.247-25"},
		{`cpf=52998224725`, "cpf=", "52998224725"},
	}
	for _, c := range cases {
		out := Line(c.in)
		if strings.Contains(out, c.mustDrop) {
			t.Errorf("%q -> %q still has %q", c.in, out, c.mustDrop)
		}
		if !strings.Contains(out, c.mustKeep) || !strings.Contains(out, Mask) {
			t.Errorf("%q -> %q lost %q or has no mask", c.in, out, c.mustKeep)
		}
	}
}

func TestNonSecretTextUnchanged(t *testing.T) {
	for _, s := range []string{
		`10.0.0.1 - - [28/Nov/2026:10:00:00 +0000] "GET /products/1234567890123?page=2 HTTP/1.1" 200 512`,
		`order 1234567890123 shipped`, // 13 digits that fail Luhn
		`id=12345678901`,              // 11 digits that fail the CPF check
		`GET /keyboard HTTP/1.1`,
	} {
		if out := Line(s); out != s {
			t.Errorf("changed non-secret line:\n in %q\nout %q", s, out)
		}
	}
}

// BK-N33: log de acesso em JSON (log_format escape=json) também tem cabeçalhos e parâmetros sensíveis.
func TestJSONKeysAreRedactedNamesKept(t *testing.T) {
	cases := []struct{ in, mustKeep, mustDrop string }{
		{`{"remote_addr":"203.0.113.9","http_authorization":"Bearer jsonT0kenZZZ","password":"jsonPw77"}`, `"http_authorization":"[REDACTED]"`, "jsonT0kenZZZ"},
		{`{"remote_addr":"203.0.113.9","http_authorization":"Bearer jsonT0kenZZZ","password":"jsonPw77"}`, `"password":"[REDACTED]"`, "jsonPw77"},
		{`{"Authorization" : "Basic dXNlcjpwYXNz"}`, `"Authorization" : "[REDACTED]"`, "dXNlcjpwYXNz"},
		{`{"http_cookie": "SESSIONID=8f1a9; theme=dark", "status": "200"}`, `"http_cookie": "[REDACTED]"`, "8f1a9"},
		{`{"sent_http_set_cookie":"sid=ck-9f8e7d; Path=/"}`, `"sent_http_set_cookie":"[REDACTED]"`, "ck-9f8e7d"},
		{`{"http_x_api_key":"k-777","http_dpop":"dp-1"}`, `"http_x_api_key":"[REDACTED]"`, "k-777"},
		{`{"http_x_api_key":"k-777","http_dpop":"dp-1"}`, `"http_dpop":"[REDACTED]"`, "dp-1"},
		{`{"client_secret":"a\"b\\c-s3cr3t","x":"1"}`, `"client_secret":"[REDACTED]","x":"1"`, "s3cr3t"},
		{`{"pin_code":123456}`, `"pin_code":"[REDACTED]"`, "123456"},
	}
	for _, c := range cases {
		out := Line(c.in)
		if strings.Contains(out, c.mustDrop) {
			t.Errorf("%q -> %q still has %q", c.in, out, c.mustDrop)
		}
		if !strings.Contains(out, c.mustKeep) {
			t.Errorf("%q -> %q lost %q", c.in, out, c.mustKeep)
		}
	}
	keep := `{"remote_addr":"203.0.113.9","request":"GET /keyboard HTTP/1.1","status":"200","body_bytes_sent":"512"}`
	if out := Line(keep); out != keep {
		t.Errorf("changed non-secret JSON line:\n in %q\nout %q", keep, out)
	}
}

// BK-N33: nome de parâmetro com percent-encoding é comparado decodificado.
func TestPercentEncodedParamNames(t *testing.T) {
	cases := []struct{ in, mustKeep, mustDrop string }{
		{`GET /login?user%5Bname%5D=ana&user%5Bpassword%5D=hunter2 HTTP/1.1`, "user%5Bpassword%5D=[REDACTED]", "hunter2"},
		{`GET /login?%70assword=hunter3 HTTP/1.1`, "%70assword=[REDACTED]", "hunter3"},
		{`GET /cb?access%5Ftoken=tok-abc123&x=1`, "access%5Ftoken=[REDACTED]", "tok-abc123"},
	}
	for _, c := range cases {
		out := Line(c.in)
		if strings.Contains(out, c.mustDrop) || !strings.Contains(out, c.mustKeep) {
			t.Errorf("%q -> %q (keep %q, drop %q)", c.in, out, c.mustKeep, c.mustDrop)
		}
	}
	if s := `GET /p?user%5Bname%5D=ana&q=%41 HTTP/1.1`; Line(s) != s {
		t.Errorf("changed non-secret encoded line: %q", Line(s))
	}
}
