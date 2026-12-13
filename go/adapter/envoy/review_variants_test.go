// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envoy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"net"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

func realClient(t *testing.T, mode string) authv3.AuthorizationClient {
	t.Helper()
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	cfg, err := gate.ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},"defaultOrigin":"https://api.example.com",
"routes":[{"id":"api","match":"/v1/**","require":"dpop","mode":"`+mode+`","owner":"team","setAt":"2026-11-20T00:00:00Z","expiresAt":"2026-12-10T00:00:00Z","changedBy":"x"}]}`, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return now }
	g := gate.NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "g", Priv: k}, gate.Options{})
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &ExtAuthz{Adapter: &core.Adapter{Gate: core.InProcess{Gate: g}}, Callers: core.Callers{Edge: map[string]bool{"envoy": true}, Loopback: "envoy"}}
	go func() { _ = Serve(lis, s) }()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = lis.Close() })
	return authv3.NewAuthorizationClient(conn)
}

func TestVariantEnvoyBoundTokenPaths(t *testing.T) {
	b := base64.RawURLEncoding.EncodeToString
	tok := b([]byte(`{"alg":"ES256","kid":"x"}`)) + "." + b([]byte(`{"sub":"u","cnf":{"jkt":"abc"}}`)) + ".c2ln"
	for _, mode := range []string{"monitor", "off"} {
		c := realClient(t, mode)
		for name, tc := range map[string]struct {
			path    string
			headers map[string]string
		}{
			"authz juntado pela borda": {"/v1/x", map[string]string{"authorization": "Bearer a.b.c, DPoP " + tok}},
			"authz unico (controle)":   {"/v1/x", map[string]string{"authorization": "DPoP " + tok}},
			"dpop juntado":             {"/v1/x", map[string]string{"authorization": "DPoP " + tok, "dpop": "a.b.c, d.e.f"}},
			"token na query":           {"/v1/x?access_token=" + tok, map[string]string{}},
			"token em cookie":          {"/v1/x", map[string]string{"cookie": "access_token=" + tok}},
		} {
			req := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{Id: "rid", Method: "GET", Path: tc.path, Host: "api.example.com", Headers: tc.headers}}}}
			resp, err := c.Check(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			allowed := resp.GetOkResponse() != nil
			t.Logf("%s/%s: allowed=%v status=%d", mode, name, allowed, resp.GetDeniedResponse().GetStatus().GetCode())
			if allowed {
				t.Errorf("%s/%s: token vinculado passou pelo Envoy", mode, name)
			}
		}
	}
}
