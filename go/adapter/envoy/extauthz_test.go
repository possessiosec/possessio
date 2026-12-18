// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envoy

import (
	"context"
	"net"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/gate"
)

type fakeGate struct {
	d    gate.Decision
	seen *gate.CheckRequest
}

func (f *fakeGate) Check(r *gate.CheckRequest) (gate.Decision, error) {
	f.seen = r
	return f.d, nil
}

// cliente gRPC de verdade sobre 127.0.0.1, para que o chamador de loopback seja resolvido como no perfil A
func client(t *testing.T, f *fakeGate, edge bool) authv3.AuthorizationClient {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &ExtAuthz{Adapter: &core.Adapter{Gate: f}, Callers: core.Callers{Edge: map[string]bool{"envoy": edge}, Loopback: "envoy"}}
	go func() { _ = Serve(lis, s) }()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = lis.Close() })
	return authv3.NewAuthorizationClient(conn)
}

func check(headers map[string]string, body string) *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Id: "rid", Method: "POST", Path: "/v1/accounts?x=1", Host: "api.example.com",
			Headers: headers, Body: body}}}}
}

func TestExtAuthzAllowPassesGateHeadersAndStrips(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Forward: true, Kind: "allow", Status: 200, Mode: "enforce",
		Set: map[string]string{"possessio-context": "eyJ.ok"}, Remove: []string{"possessio-context"}}}
	c := client(t, f, true)
	resp, err := c.Check(context.Background(), check(map[string]string{"authorization": "DPoP t", "possessio-context": "forjado",
		"x-possessio-device": "d", "client-cert": ":AAAA:", "x-forwarded-client-cert": "Hash=ab"}, `{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	ok := resp.GetOkResponse()
	if resp.GetStatus().GetCode() != 0 || ok == nil || len(ok.Headers) != 1 || ok.Headers[0].Header.Value != "eyJ.ok" {
		t.Fatal(resp)
	}
	rm := map[string]bool{}
	for _, h := range ok.HeadersToRemove {
		rm[h] = true
	}
	if rm["possessio-context"] || !rm["x-possessio-device"] || !rm["x-possessio-user"] {
		t.Fatal(ok.HeadersToRemove)
	}
	// fonte padrão (RFC 9440): o Client-Cert da borda segue; o XFCC, de outra fonte, fica fora (S-0062)
	if !f.seen.EdgeCaller || f.seen.Headers["client-cert"][0] != ":AAAA:" || f.seen.Headers["x-forwarded-client-cert"] != nil ||
		!rm["x-forwarded-client-cert"] || f.seen.Headers["possessio-context"] != nil {
		t.Fatal(f.seen)
	}
	if f.seen.RequestID != "rid" || f.seen.Method != "POST" || f.seen.RawPath != "/v1/accounts?x=1" || !f.seen.BodySeen {
		t.Fatal(f.seen)
	}
}

func TestExtAuthzDenyKeepsGateStatusAndBody(t *testing.T) {
	for _, c := range []struct {
		d    gate.Decision
		grpc int32
	}{
		{gate.Decision{Kind: "deny", Status: 401, Reason: "proof.MISSING", Mode: "monitor",
			ResponseHeaders: map[string]string{"www-authenticate": "DPoP"}, Body: `{"error":"invalid_token"}`}, 16},
		{gate.Decision{Kind: "deny", Status: 403, Reason: "binding.X", Mode: "enforce", Body: `{"error":"forbidden"}`}, 7},
		{gate.Decision{Kind: "deny", Status: 503, Reason: "unavailable.REPLAY", Mode: "enforce"}, 14},
	} {
		f := &fakeGate{d: c.d}
		resp, err := client(t, f, false).Check(context.Background(), check(map[string]string{"x-forwarded-client-cert": "Hash=ab"}, ""))
		if err != nil {
			t.Fatal(err)
		}
		den := resp.GetDeniedResponse()
		if resp.GetStatus().GetCode() != c.grpc || den == nil || int(den.Status.Code) != c.d.Status || den.Body != c.d.Body {
			t.Fatal(resp)
		}
		if f.seen.EdgeCaller || f.seen.Headers["x-forwarded-client-cert"] != nil {
			t.Fatal("XFCC de chamador sem borda chegou ao gate")
		}
	}
}

func TestExtAuthzPartialBodyIsNotSeen(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401}}
	_, _ = client(t, f, true).Check(context.Background(), check(map[string]string{"x-envoy-auth-partial-body": "true"}, "abc"))
	if f.seen.BodySeen || f.seen.Headers["x-envoy-auth-partial-body"] != nil {
		t.Fatal(f.seen)
	}
}

func TestExtAuthzMalformedIsUnavailable(t *testing.T) {
	f := &fakeGate{}
	resp, _ := client(t, f, true).Check(context.Background(), &authv3.CheckRequest{})
	if resp.GetDeniedResponse() == nil || resp.GetDeniedResponse().Status.Code != 503 || f.seen != nil {
		t.Fatal(resp)
	}
}

// Re-onboarding (S-0018): o gate responde no lugar do backend com HTML e mais de um Set-Cookie; o content-type do
// gate fica, e cada cookie vai num cabeçalho próprio, acrescentado (nunca sobrescrito).
func TestExtAuthzRespondKeepsContentTypeAndEveryCookie(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Kind: "respond", Status: 200, Mode: "enforce", Body: "<p>ok</p>",
		ResponseHeaders: map[string]string{"content-type": "text/html; charset=utf-8"}, ResponseCookies: []string{"a=1; Path=/", "b=2; Path=/"}}}
	resp, err := client(t, f, true).Check(context.Background(), check(nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	den := resp.GetDeniedResponse()
	if den == nil || den.Status.Code != 200 || den.Body != "<p>ok</p>" {
		t.Fatal(resp)
	}
	var ctype, cookies []string
	for _, h := range den.Headers {
		switch h.Header.Key {
		case "content-type":
			ctype = append(ctype, h.Header.Value)
		case "set-cookie":
			cookies = append(cookies, h.Header.Value)
			if h.AppendAction != corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD {
				t.Errorf("Set-Cookie sobrescreve: %v", h.AppendAction)
			}
		}
	}
	if len(ctype) != 1 || ctype[0] != "text/html; charset=utf-8" || len(cookies) != 2 {
		t.Fatalf("content-type %v, cookies %v", ctype, cookies)
	}
	// na passagem os cookies vão ao cliente junto com a resposta do backend
	f.d = gate.Decision{Forward: true, Kind: "allow", Status: 200, Set: map[string]string{"possessio-context": "x"}, ResponseCookies: []string{"c=3"}}
	resp, err = client(t, f, true).Check(context.Background(), check(nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	ok := resp.GetOkResponse()
	if ok == nil || len(ok.ResponseHeadersToAdd) != 1 || ok.ResponseHeadersToAdd[0].Header.Key != "set-cookie" ||
		ok.ResponseHeadersToAdd[0].AppendAction != corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD {
		t.Fatal(resp)
	}
}
