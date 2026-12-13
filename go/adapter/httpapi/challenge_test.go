// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"strconv"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/gate"
)

var passed = gate.Decision{Forward: true, Kind: "allow", Status: 200, Mode: "enforce", RouteID: "enroll",
	Set: map[string]string{"possessio-context": "eyJ.ok.sig"}, Remove: append([]string{"possessio-context"}, challenge.Headers...),
	ResponseHeaders: map[string]string{challenge.HeaderPass: "p1.a.b"}}

var challenged = gate.Decision{Kind: "challenge", Status: 429, Reason: "challenge.REQUIRED", Mode: "enforce", RouteID: "enroll",
	ResponseHeaders: map[string]string{challenge.HeaderChallenge: "pow v1.a.b"}, Body: `{"error":"challenge_required"}`}

// BK-CH14 e BK-CH10 no /v1/check: sourceAddress declarado pelo gateway e os cabeçalhos do desafio chegam ao gate; o
// passe volta em response.headers e o desafio sai com 429.
func TestCheckAPIChallenge(t *testing.T) {
	f := &fakeGate{d: passed}
	srv := server(f, false)
	defer srv.Close()
	body := `{"method":"POST","path":"/v1/enroll","sourceAddress":"203.0.113.7","headers":{"possessio-pow":["v1.a.b~n"],"possessio-pass":["p1.x.y"]}}`
	raw := readBody(do(t, "POST", srv.URL+"/v1/check", body, nil))
	if f.seen.SourceAddress != "203.0.113.7" || len(f.seen.Headers[challenge.HeaderSolution]) != 1 || len(f.seen.Headers[challenge.HeaderPass]) != 1 {
		t.Fatalf("%+v", f.seen)
	}
	if !strings.Contains(raw, `"response":{"headers":{"possessio-pass":"p1.a.b"}`) || !strings.Contains(raw, `"possessio-pow"`) {
		t.Fatal(raw)
	}
	f.d = challenged
	raw = readBody(do(t, "POST", srv.URL+"/v1/check", body, nil))
	if !strings.Contains(raw, `"decision":"challenge","status":429`) || !strings.Contains(raw, `"possessio-challenge":"pow v1.a.b"`) {
		t.Fatal(raw)
	}
	if _, err := ParseCheck(`{"method":"GET","path":"/","sourceAddress":7}`, core.Caller{}); err == nil {
		t.Fatal("sourceAddress não textual aceito")
	}
}

// /v1/authz (Envoy http_service) e /v1/auth-request (nginx): o passe sai na passagem; o desafio, com 429 no Envoy e
// 403 + possessio-status 429 no nginx.
func TestHTTPGatewaysChallenge(t *testing.T) {
	f := &fakeGate{d: passed}
	srv := server(f, false)
	defer srv.Close()
	resp := do(t, "GET", srv.URL+"/v1/authz/v1/enroll", "", map[string]string{challenge.HeaderPass: "p1.x.y"})
	_ = readBody(resp)
	if resp.StatusCode != 200 || resp.Header.Get(challenge.HeaderPass) != "p1.a.b" ||
		!strings.Contains(resp.Header.Get("x-envoy-auth-headers-to-remove"), challenge.HeaderPass) {
		t.Fatal(resp.Header)
	}
	if len(f.seen.Headers[challenge.HeaderPass]) != 1 {
		t.Fatal("passe do cliente não chegou ao gate")
	}
	resp = do(t, "GET", srv.URL+"/v1/auth-request", "", map[string]string{OriginalURI: "/v1/enroll", OriginalMethod: "POST"})
	_ = readBody(resp)
	if resp.StatusCode != 200 || resp.Header.Get(challenge.HeaderPass) != "p1.a.b" {
		t.Fatal(resp.Header)
	}
	f.d = challenged
	resp = do(t, "GET", srv.URL+"/v1/authz/v1/enroll", "", nil)
	if b := readBody(resp); resp.StatusCode != 429 || resp.Header.Get(challenge.HeaderChallenge) != "pow v1.a.b" || b != challenged.Body {
		t.Fatal(resp.StatusCode, resp.Header, b)
	}
	resp = do(t, "GET", srv.URL+"/v1/auth-request", "", map[string]string{OriginalURI: "/v1/enroll", OriginalMethod: "POST"})
	_ = readBody(resp)
	if resp.StatusCode != 403 || resp.Header.Get(StatusHeader) != strconv.Itoa(429) || resp.Header.Get(challenge.HeaderChallenge) != "pow v1.a.b" {
		t.Fatal(resp.StatusCode, resp.Header)
	}
}
