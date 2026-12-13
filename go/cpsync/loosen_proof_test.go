// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"maps"
	"testing"
	"time"
)

func TestPolicyChangeDistinguishesIndeterminateFromKnown(t *testing.T) {
	old := &State{Policy: Policy{AntiDowngrade: true, Routes: []RouteSpec{
		{ID: "existing", Match: "/existing/**", Require: "dpop", Mode: "enforce"},
	}}}
	for _, tc := range []struct {
		name  string
		route RouteSpec
		want  bool
	}{
		{"default destination written", RouteSpec{ID: "new", Match: "/new/**", Backend: "default", Require: "dpop+device", Mode: "enforce"}, false},
		{"implicit backend is the route id", RouteSpec{ID: "new", Match: "/new/**", Require: "dpop+device", Mode: "enforce"}, true},
		{"explicit destination", RouteSpec{ID: "new", Match: "/new/**", Origin: "https://synthetic.invalid", Require: "dpop+device", Mode: "enforce"}, true},
		{"explicit destination in monitor", RouteSpec{ID: "new", Match: "/new/**", Backend: "secondary", Require: "dpop", Mode: "monitor"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := &Bundle{Policy: Policy{AntiDowngrade: true, Routes: []RouteSpec{old.Policy.Routes[0], tc.route}}}
			why, unknown := classifyPolicyChange(old, next)
			if unknown != tc.want || (unknown && len(why) == 0) {
				t.Fatalf("indeterminate=%v, reasons=%v; want %v", unknown, why, tc.want)
			}
		})
	}
}

func TestTrustComparisonUsesPublishedJWKSBindings(t *testing.T) {
	withID := func(id string) map[string]any {
		k := pubJWK(newKey(t))
		k["kid"] = id
		return k
	}
	a, b := withID("a"), withID("b")
	old := &State{Trust: Trust{HasJWKS: true, JWKS: []map[string]any{a, b}}}
	changed := maps.Clone(a)
	changed["kid"] = "alternate"
	for _, tc := range []struct {
		name string
		keys []map[string]any
		want bool
	}{
		{"reordered", []map[string]any{b, a}, false},
		{"restrictive removal", []map[string]any{b}, false},
		{"binding changed", []map[string]any{changed, b}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := &Bundle{Trust: Trust{HasJWKS: true, JWKS: tc.keys}}
			why, unknown := classifyPolicyChange(old, next)
			if unknown != tc.want || (unknown && len(why) == 0) {
				t.Fatalf("indeterminate=%v, reasons=%v; want %v", unknown, why, tc.want)
			}
		})
	}
}

func TestLooseningAlwaysNeedsLocalApproval(t *testing.T) {
	if !requiresLocalApproval(false, true) || !requiresLocalApproval(true, false) || !requiresLocalApproval(true, true) {
		t.Fatal("afrouxar ou mudança indeterminada sem a segunda assinatura")
	}
	if requiresLocalApproval(false, false) {
		t.Fatal("aperto comprovado não pede a segunda assinatura")
	}
}

func TestVerifyExplicitDestinationNeedsLocalApproval(t *testing.T) {
	f := newFixture(t)
	payload := f.payload(1, f.now.Add(-time.Minute), f.now.Add(time.Hour))
	policy := payload["policy"].(map[string]any)
	policy["routes"] = append(policy["routes"].([]any), map[string]any{
		"id": "reports", "match": "/reports/**", "require": "dpop+device",
		"origin": "https://reports.synthetic.invalid",
	})
	reasons, err := PolicyChanges(f.initial, policy)
	if err != nil || len(reasons) == 0 {
		t.Fatalf("preview should request local approval: %v, %v", reasons, err)
	}
	if d := Verify(signBundle(t, payload, f.control), f.initial, f.floor, f.now); d.Kind != KindRefuse || d.Reason != "floor.SECOND_SIGNATURE" {
		t.Fatalf("unapproved configuration: %s %s", d.Kind, d.Reason)
	}
	if d := Verify(signBundle(t, payload, f.control, f.local), f.initial, f.floor, f.now); d.Kind != KindApply || !d.Loosening {
		t.Fatalf("approved configuration: %s %s", d.Kind, d.Reason)
	}
}

func TestDestinationProofNeedsFullRouteCoverage(t *testing.T) {
	oldRoute := RouteSpec{ID: "old", Match: "/reports/**", Origin: "https://reports.synthetic.invalid",
		Require: "dpop", Mode: "enforce", Methods: []string{"GET"}}
	old := &State{Policy: Policy{Routes: []RouteSpec{oldRoute}}}
	for _, tc := range []struct {
		name, path string
		methods    []string
		want       bool
	}{
		{"fully covered", "/reports/daily", []string{"GET"}, false},
		{"not covered for all methods", "/reports/daily", nil, true},
		{"not covered on all paths", "/**", []string{"GET"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nextRoute := RouteSpec{ID: "new", Match: tc.path, Methods: tc.methods, Origin: oldRoute.Origin, Backend: oldRoute.ID,
				Require: "dpop+device", Mode: "enforce"}
			_, unknown := classifyPolicyChange(old, &Bundle{Policy: Policy{Routes: []RouteSpec{oldRoute, nextRoute}}})
			if unknown != tc.want {
				t.Fatalf("indeterminate=%v; want %v", unknown, tc.want)
			}
		})
	}
}
