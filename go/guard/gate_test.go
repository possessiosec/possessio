// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

// O guard como extensão do gate: só restringe, vê o corpo quando a borda manda, e patch de corpo em enforce
// recusa quando a borda não mandou o corpo (A1).

func guardGate(t *testing.T, s *Service) *gate.Gate {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	cfg, err := gate.ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},"defaultOrigin":"https://api.example.com",
"routes":[{"id":"orders","match":"/orders/**","require":"dpop","mode":"monitor","owner":"team",
"setAt":"2027-01-10T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z","changedBy":"x"}]}`, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return now }
	return gate.NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "g", Priv: k},
		gate.Options{Extensions: []gate.DecisionExtension{GateExtension{Service: s}}})
}

func order(body string, seen bool) *gate.CheckRequest {
	return &gate.CheckRequest{RequestID: "r", Method: "POST", RawPath: "/orders", Headers: map[string][]string{
		"content-type": {"application/json"}, "content-length": {itoa(len(body))}}, Body: []byte(body), BodySeen: seen}
}

func TestGuardExtensionOnlyRestricts(t *testing.T) {
	c := orders(t, "enforce")
	s := NewService(&RecordingTelemetry{}, nil)
	s.Install(policy(c, patchOn(t, text(t, "patch-note-sqli.json"), c)))
	g := guardGate(t, s)
	if d := g.Check(order(validOrder, true)); !d.Forward {
		t.Fatal("pedido válido:", d)
	}
	d := g.Check(order(`{"sku":"ABC-1234","quantity":2,"x":1}`, true))
	if d.Forward || d.Status != 400 || d.Reason != "guard.contract_violation" || !strings.Contains(d.Body, `"field":"/"`) {
		t.Fatal("campo extra:", d)
	}
	if d := g.Check(order(attack, true)); d.Forward || d.Reason != "guard.virtual_patch" {
		t.Fatal("ataque:", d)
	}
	// a borda não mandou o corpo: o patch de corpo em enforce não vira passagem livre (A1, ST-117)
	if d := g.Check(order(attack, false)); d.Forward || !strings.Contains(d.Body, "VP-0001") {
		t.Fatal("sem corpo:", d)
	}
	if strings.Contains(g.Check(order(attack, true)).Body, "OR 1=1") {
		t.Fatal("valor na resposta")
	}
}

func TestGuardWithoutPolicyFailsClosedThroughTheGate(t *testing.T) {
	g := guardGate(t, NewService(&RecordingTelemetry{}, nil))
	if d := g.Check(order(validOrder, true)); d.Forward || d.Status != 503 {
		t.Fatal(d)
	}
}
