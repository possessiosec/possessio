// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pcontext"
	"possessiosec.com/possessio/go/server"
)

// TestRealContextFromTheGateSigner: the assertion the gate signs (server.ContextSigner) gives the identity, with the
// claim names the gate writes (sub, device_id); a replayed or tampered assertion gives none (BK-QC11).
func TestRealContextFromTheGateSigner(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	key := server.AssertionKey{Kid: "gate-1", Priv: priv}
	signer := &server.ContextSigner{Key: key, Issuer: "https://gate.example.com", Lifetime: 30 * time.Second, Clock: clock}
	sub, dev := "alice", "dev-a"
	jws, err := signer.Sign(server.ContextClaims{Aud: "legacy", Sub: &sub, DeviceID: &dev, Mode: "enforce", HTM: "GET",
		HTU: "https://public.example.com/conta/", RID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig([]byte(`{"routes":[{"id":"conta","prefix":"/conta/","relations":["cross_account"]}],
		"context":{"issuer":"https://gate.example.com","audience":"legacy","origin":"https://public.example.com"}}`))
	if err != nil {
		t.Fatal(err)
	}
	v := &pcontext.Verifier{Keys: server.NewJwksResolver(func() (string, error) { return key.PublicJWKS(), nil }, 30*time.Second, clock),
		Issuer: "https://gate.example.com", Audience: "legacy", Clock: clock, Replay: server.NewMemoryReplayCache(clock)}
	g := New(cfg, nil, DefaultModes(), Options{Context: v, Clock: clock, Log: func(string) {}})
	r := Request{Headers: [][2]string{{":method", "GET"}, {":path", "/conta/?id=7"}, {":authority", "internal:8080"},
		{"possessio-context", jws}}}
	x, _ := g.Request(r)
	if x.Identity() == nil || x.Identity().Subject != "alice" || x.Identity().Device != "dev-a" {
		t.Fatalf("identity from the signed context: %+v", x.Identity())
	}
	if x, _ = g.Request(r); x.Identity() != nil {
		t.Fatal("replayed assertion gives no identity")
	}
	r.Headers[3][1] = jws[:len(jws)-2] + "AA"
	if x, _ = g.Request(r); x.Identity() != nil {
		t.Fatal("tampered assertion gives no identity")
	}
}

// TestFailedChecksContextGivesNoIdentity: a request forwarded in monitor or off with a refused check carries a signed
// assertion whose sub and device_id are what the client presented. The guard must not take identity from it.
func TestFailedChecksContextGivesNoIdentity(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	key := server.AssertionKey{Kid: "gate-1", Priv: priv}
	signer := &server.ContextSigner{Key: key, Issuer: "https://gate.example.com", Lifetime: 30 * time.Second, Clock: clock}
	sub, dev := "alice", "dev-a"
	jws, err := signer.Sign(server.ContextClaims{Aud: "legacy", Sub: &sub, DeviceID: &dev, Mode: "monitor", HTM: "GET",
		HTU: "https://public.example.com/conta/", RID: "r1", ChecksFailed: true})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig([]byte(`{"routes":[{"id":"conta","prefix":"/conta/","relations":["cross_account"]}],
		"context":{"issuer":"https://gate.example.com","audience":"legacy","origin":"https://public.example.com"}}`))
	if err != nil {
		t.Fatal(err)
	}
	resolver := server.NewJwksResolver(func() (string, error) { return key.PublicJWKS(), nil }, 30*time.Second, clock)
	v := &pcontext.Verifier{Keys: resolver, Issuer: "https://gate.example.com", Audience: "legacy", Clock: clock,
		Replay: server.NewMemoryReplayCache(clock)}
	g := New(cfg, nil, DefaultModes(), Options{Context: v, Clock: clock, Log: func(string) {}})
	r := Request{Headers: [][2]string{{":method", "GET"}, {":path", "/conta/?id=7"}, {":authority", "internal:8080"},
		{"possessio-context", jws}}}
	if x, _ := g.Request(r); x.Identity() != nil {
		t.Fatalf("identity taken from an assertion with failed checks: %+v", x.Identity())
	}
	// who measures monitor opts in and reads the claim
	m := &pcontext.Verifier{Keys: resolver, Issuer: "https://gate.example.com", Audience: "legacy", Clock: clock,
		Replay: server.NewMemoryReplayCache(clock), AcceptFailedChecks: true}
	claims, err := m.Verify([]string{jws}, "GET", "https://public.example.com/conta/")
	if err != nil || pcontext.ChecksPassed(claims) {
		t.Fatalf("opt-in verifier: err=%v claims=%v", err, claims)
	}
}
