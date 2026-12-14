// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envoy

import (
	"context"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/gate"
)

// S-0032: o passe do desafio volta ao cliente por response_headers_to_add (BK-CH15), não ao backend.
func TestExtAuthzReturnsPassHeader(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Forward: true, Kind: "allow", Status: 200, Set: map[string]string{"possessio-context": "x"},
		Remove: append([]string{"possessio-context"}, challenge.Headers...), ResponseHeaders: map[string]string{challenge.HeaderPass: "p1.a.b"}}}
	resp, err := client(t, f, false).Check(context.Background(), check(nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	ok := resp.GetOkResponse()
	got := ok.GetResponseHeadersToAdd()
	if len(got) != 1 || got[0].GetHeader().GetKey() != challenge.HeaderPass || got[0].GetHeader().GetValue() != "p1.a.b" {
		t.Fatalf("%v", got)
	}
	for _, h := range ok.GetHeaders() {
		if h.GetHeader().GetKey() == challenge.HeaderPass {
			t.Fatal("passe foi para o backend")
		}
	}
	rm := map[string]bool{}
	for _, h := range ok.GetHeadersToRemove() {
		rm[h] = true
	}
	for _, h := range challenge.Headers {
		if !rm[h] {
			t.Errorf("%s chega ao backend", h)
		}
	}
}

// BK-CH05: 429 com o desafio, RESOURCE_EXHAUSTED no gRPC (nunca 401, que dispararia a nova prova DPoP).
func TestExtAuthzChallengeIs429(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Kind: "challenge", Status: 429, Reason: "challenge.REQUIRED",
		ResponseHeaders: map[string]string{challenge.HeaderChallenge: "pow v1.a.b"}, Body: `{"error":"challenge_required"}`}}
	resp, err := client(t, f, false).Check(context.Background(), check(nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	den := resp.GetDeniedResponse()
	if resp.GetStatus().GetCode() != 8 || den == nil || den.GetStatus().GetCode() != 429 || den.GetBody() != `{"error":"challenge_required"}` {
		t.Fatal(resp)
	}
	found := false
	for _, h := range den.GetHeaders() {
		found = found || h.GetHeader().GetKey() == challenge.HeaderChallenge && h.GetHeader().GetValue() == "pow v1.a.b"
	}
	if !found {
		t.Fatal(den.GetHeaders())
	}
}

// BK-CH14 e BK-CH10: o par visto pelo Envoy chega ao gate como sujeito, e os cabeçalhos do desafio do cliente chegam
// ao gate (que os consome e remove), enquanto os de identidade continuam descartados.
func TestExtAuthzSourceAddressAndChallengeHeadersReachGate(t *testing.T) {
	f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401}}
	req := check(map[string]string{challenge.HeaderSolution: "v1.a.b~n", challenge.HeaderPass: "p1.a.b",
		challenge.HeaderResponse: "tok", challenge.HeaderPassCookie: "1", "possessio-context": "forjado"}, "")
	req.Attributes.Source = &authv3.AttributeContext_Peer{Address: &corev3.Address{Address: &corev3.Address_SocketAddress{
		SocketAddress: &corev3.SocketAddress{Address: "203.0.113.7"}}}}
	if _, err := client(t, f, false).Check(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if f.seen.SourceAddress != "203.0.113.7" {
		t.Fatalf("endereço do par: %q", f.seen.SourceAddress)
	}
	for _, h := range challenge.Headers {
		if len(f.seen.Headers[h]) != 1 {
			t.Errorf("%s não chegou ao gate", h)
		}
	}
	if f.seen.Headers["possessio-context"] != nil {
		t.Fatal("cabeçalho de identidade chegou ao gate")
	}
}
