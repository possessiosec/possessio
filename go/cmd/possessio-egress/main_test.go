// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"

	"possessiosec.com/possessio/go/egress"
)

func TestPlanListen(t *testing.T) {
	if err := planListen("127.0.0.1:9193", tlsFlags{}); err != nil {
		t.Fatal(err)
	}
	if err := planListen("0.0.0.0:9193", tlsFlags{}); err == nil {
		t.Fatal("clear text off loopback must be refused")
	}
	if err := planListen("0.0.0.0:9193", tlsFlags{cert: "c", key: "k", clientCA: "ca", callers: "envoy"}); err == nil {
		t.Fatal("caller must be a SPIFFE ID")
	}
	if err := planListen("0.0.0.0:9193", tlsFlags{cert: "c", key: "k", clientCA: "ca", callers: "spiffe://example.com/envoy"}); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAndModes(t *testing.T) {
	d := t.TempDir()
	w := func(n, s string) string {
		p := filepath.Join(d, n)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := w("egress.json", `{"routes":[{"id":"conta","prefix":"/conta/","relations":["cross_account"]}]}`)
	owners := w("owners.json", `{"canaries":[{"value":"pcAAAAAAAAAAAAAAAAAAAAAAAAAA","owners":["alice"]}]}`)
	c, o, m, err := load(cfg, owners, filepath.Join(d, "missing.json"))
	if err != nil || len(c.Routes) != 1 || o.Len() != 1 || m != egress.DefaultModes() {
		t.Fatalf("load: %v %v", m, err)
	}
	bad := w("bad.json", `{"canaries":[{"value":"short","owners":["a"]}]}`)
	if _, _, _, err = load(cfg, bad, ""); err == nil {
		t.Fatal("invalid owners must fail")
	}
	mode := w("mode.json", `{"owner_field":"enforce"}`)
	if m, err = readModes(mode); err != nil || m.OwnerField != egress.ModeEnforce || m.Canary != egress.ModeEnforce {
		t.Fatalf("modes %v %v", m, err)
	}
}
