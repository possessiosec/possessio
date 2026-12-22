// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// ST-1156: BK-CP55. Every application starts under observation; what the operator approved is never touched.
func TestSeedObservesOnly(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "store")}
	shop := App{ID: "shop", Hosts: []string{"Shop.example.com", "shop.example.com:8443"}}
	if v, added, err := s.Seed([]App{shop}, day(0)); v != 1 || !added || err != nil {
		t.Fatal(v, added, err)
	}
	p, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range shop.Hosts {
		_, r := p.Lookup(strings.ToLower(h), "/any")
		if r == nil || r.Enforce != "" || r.ReportOnly != Baseline() || !r.Learn || r.Scripts.Mode != ScriptOff {
			t.Fatalf("%s: %+v", h, r)
		}
	}
	if v, added, err := s.Seed([]App{shop}, day(1)); v != 1 || added || err != nil {
		t.Fatal("same applications, no new version:", v, added, err)
	}
	enforced := `{"version":1,"apps":[{"id":"shop","hosts":["shop.example.com"],"routes":[{"prefix":"/","enforce":"default-src 'self'","scripts":{"mode":"off"}}]}]}`
	if _, err := s.Approve([]byte(enforced), "ana", "enforce", day(2)); err != nil {
		t.Fatal(err)
	}
	intra := App{ID: "intra", Hosts: []string{"intra.example.com"}}
	if v, added, err := s.Seed([]App{shop, intra}, day(3)); v != 3 || !added || err != nil {
		t.Fatal(v, added, err)
	}
	p, _ = s.Current()
	if _, r := p.Lookup("shop.example.com:8443", "/"); r == nil || r.Enforce == "" {
		t.Fatalf("a new address of a known application takes its policy: %+v", r)
	}
	if _, r := p.Lookup("intra.example.com", "/"); r == nil || r.Enforce != "" {
		t.Fatalf("%+v", r)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "versions", "3.json"), []byte(`{"version":3,"apps":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Seed([]App{{ID: "x", Hosts: []string{"x.example.com"}}}, day(4)); err == nil {
		t.Fatal("a store changed after approval is not seeded over")
	}
}

// ST-1158: BK-CP56. Writers at the same time keep the chain whole, and a computed version never replaces a newer one.
func TestStoreWriters(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "store")}
	raw := []byte(policyJSON(""))
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Approve(raw, "ana", "x", day(0)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if h, err := s.History(); err != nil || len(h) != 12 {
		t.Fatal(len(h), err)
	}
	if p, err := s.Current(); err != nil || p.Version != 12 {
		t.Fatal(err)
	}
	if _, err := s.ApproveFrom(11, raw, AutoBy, "stale", day(0)); !errors.Is(err, ErrMoved) {
		t.Fatal(err)
	}
}

// ST-647: BK-CP82. Code run by eval would stop working in enforce: it waits for an operator.
func TestEvalBlocksPromotion(t *testing.T) {
	cur := mustPolicy(t, policyJSON(""))
	l := learnerOf(Event{Time: day(0), Event: "csp.violation", App: "intranet", Route: "/", Violation: &Violation{Document: "/", Directive: "script-src", Blocked: "eval"}})
	if pr, _ := Promote(cur, l.Candidates(), nil, false, day(30)); pr.Next != nil || pr.States[0].State != StateBlocked {
		t.Fatalf("%+v", pr.States[0])
	}
}
