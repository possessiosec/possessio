// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package envoy

import (
	"context"
	"testing"

	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/gate"
)

// S-0033, BK-RS30: pontos, motivos e a nota do navegador vão ao Envoy como metadados dinâmicos do ext_authz, na
// recusa 429 e na passagem; sem pontuação, sem metadados.
func TestExtAuthzRiskMetadata(t *testing.T) {
	v := 0.25
	risk := &challenge.Risk{Points: 70, Reasons: []string{"tls.LISTED", "rhythm.RATE"}, Behavior: &v, BehaviorSource: "bot-signal"}
	for _, d := range []gate.Decision{
		{Kind: "challenge", Status: 429, Reason: "challenge.REQUIRED", Risk: risk},
		{Forward: true, Kind: "allow", Status: 200, Risk: risk},
	} {
		resp, err := client(t, &fakeGate{d: d}, true).Check(context.Background(), check(nil, ""))
		if err != nil {
			t.Fatal(err)
		}
		got := resp.GetDynamicMetadata().GetFields()
		if got["possessio_risk_points"].GetNumberValue() != 70 || got["possessio_risk_reasons"].GetStringValue() != "tls.LISTED,rhythm.RATE" ||
			got["possessio_behavior_score"].GetNumberValue() != 0.25 || got["possessio_behavior_source"].GetStringValue() != "bot-signal" {
			t.Fatalf("%s: %v", d.Kind, got)
		}
	}
	resp, err := client(t, &fakeGate{d: gate.Decision{Forward: true, Kind: "allow", Status: 200}}, true).Check(context.Background(), check(nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetDynamicMetadata() != nil {
		t.Fatal("sem risco, sem metadados")
	}
	if riskMetadata(nil) != nil {
		t.Fatal("sem risco, sem metadados")
	}
}

// BK-RS10: o fingerprint TLS só chega ao gate quando o chamador é a borda (o Envoy de referência o sobrescreve antes
// de qualquer filtro); de outro chamador ele é do cliente e sai também do pedido ao backend. A nota do navegador
// chega ao gate de qualquer chamador, que só a registra.
func TestExtAuthzTLSFingerprintOnlyFromEdge(t *testing.T) {
	h := map[string]string{challenge.HeaderTLSFingerprint: "ja3:abc", challenge.HeaderBehavior: "v=1;score=0.9"}
	edge := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401}}
	if _, err := client(t, edge, true).Check(context.Background(), check(h, "")); err != nil {
		t.Fatal(err)
	}
	if got := edge.seen.Headers[challenge.HeaderTLSFingerprint]; len(got) != 1 || got[0] != "ja3:abc" || !edge.seen.EdgeCaller {
		t.Fatalf("borda: fingerprint não chegou ao gate: %v", edge.seen.Headers)
	}
	if len(edge.seen.Headers[challenge.HeaderBehavior]) != 1 {
		t.Fatal("borda: nota do navegador não chegou ao gate")
	}

	other := &fakeGate{d: gate.Decision{Forward: true, Kind: "allow", Status: 200}}
	resp, err := client(t, other, false).Check(context.Background(), check(h, ""))
	if err != nil {
		t.Fatal(err)
	}
	if other.seen.Headers[challenge.HeaderTLSFingerprint] != nil {
		t.Fatal("chamador fora da borda: fingerprint do cliente chegou ao gate")
	}
	if len(other.seen.Headers[challenge.HeaderBehavior]) != 1 {
		t.Fatal("nota do navegador não chegou ao gate")
	}
	removed := false
	for _, x := range resp.GetOkResponse().GetHeadersToRemove() {
		removed = removed || x == challenge.HeaderTLSFingerprint
	}
	if !removed {
		t.Fatal("fingerprint do cliente chega ao backend")
	}
}
