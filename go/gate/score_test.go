// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"strings"
	"testing"
)

var listed = map[string]any{"underAttackBits": 12, "difficultyBits": 12,
	"score": map[string]any{"mode": "enforce", "threshold": 50, "tls": map[string]any{"suspicious": []any{"ja3:bad"}, "points": 60}}}

// Fora do ataque, um cliente com fingerprint listado recebe o desafio; os outros, não (S-0033).
func TestRiskChallengesOneClientOutsideAttack(t *testing.T) {
	f := newFixture(t, true, listed)
	r := f.request(f.stray, "/v1/enroll", "new-user", map[string]string{"possessio-tls-fingerprint": "ja3:bad"})
	r.EdgeCaller = true
	d := f.g.Check(r)
	if d.Kind != "challenge" || d.Risk == nil || d.Risk.Points != 60 || !strings.Contains(d.Body, `"difficulty":13`) {
		t.Fatalf("fingerprint listado vindo da borda: desafio com +1 bit: %+v", d)
	}
	ok := f.request(f.stray, "/v1/enroll", "new-user", map[string]string{"possessio-tls-fingerprint": "ja3:good"})
	ok.EdgeCaller = true
	if d := f.g.Check(ok); !d.Forward {
		t.Fatalf("outro fingerprint passa: %+v", d)
	}
}

// O fingerprint só conta se veio da borda; e nunca chega ao backend.
func TestFingerprintOnlyFromEdge(t *testing.T) {
	f := newFixture(t, true, listed)
	r := f.request(f.stray, "/v1/enroll", "new-user", map[string]string{"possessio-tls-fingerprint": "ja3:bad", "possessio-behavior": "v=1;score=0.9"})
	d := f.g.Check(r)
	if !d.Forward || d.Risk == nil || d.Risk.Points != 0 {
		t.Fatalf("cabeçalho de fora da borda não pontua: %+v", d)
	}
	for _, h := range []string{"possessio-tls-fingerprint", "possessio-behavior"} {
		if !contains(d.Remove, h) {
			t.Errorf("%s chega ao backend", h)
		}
	}
	if d.Risk.Behavior == nil || *d.Risk.Behavior != 0.9 {
		t.Fatalf("nota do navegador registrada: %+v", d.Risk)
	}
}

func TestRiskNeverDenies(t *testing.T) {
	m := map[string]any{"score": map[string]any{"mode": "enforce", "threshold": 1, "tls": map[string]any{"suspicious": []any{"ja3:bad"}, "points": 100}}}
	f := newFixture(t, true, m)
	r := f.request(f.dev, "/v1/accounts/1", "user-1", map[string]string{"possessio-tls-fingerprint": "ja3:bad"})
	r.EdgeCaller = true
	if d := f.g.Check(r); !d.Forward || d.Risk.Points != 100 {
		t.Fatalf("aparelho cadastrado com nota alta segue isento; a nota nunca recusa: %+v", d)
	}
}

// Os metadados do ext_authz (BK-RS30) estão em go/adapter/envoy/score_test.go: o ext_authz saiu do gate (S-0023).
