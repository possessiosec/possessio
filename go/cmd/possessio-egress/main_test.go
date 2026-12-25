// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if m, err = readModes(mode); err != nil || m.OwnerField != egress.ModeEnforce || m.Canary != egress.ModeMonitor {
		t.Fatalf("modes %v %v", m, err)
	}
}

// ST-1272: the operator decides on promotion from this text, so it must tell a stopped service, an unknown
// application and answers without identity.
func TestPrintStatus(t *testing.T) {
	d := t.TempDir()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	st := egress.Status{At: now, Apps: []egress.AppStatus{
		{App: "shop", Host: "shop.example.com", Canary: egress.ModeMonitor, OwnerField: egress.ModeMonitor,
			Counts: egress.Counts{Responses: 40, Unverified: 2, WouldBlock: map[string]uint64{string(egress.CrossAccount): 3}}},
		{App: "api", Alarm: "x"},
	}}
	show := func(app string, at time.Time) (string, error) {
		var b strings.Builder
		err := printStatus(&b, d, app, at)
		return b.String(), err
	}
	if _, err := show("", now); err == nil {
		t.Fatal("no status file must be an error")
	}
	if err := writeStatus(d, st); err != nil {
		t.Fatal(err)
	}
	out, err := show("shop", now)
	if err != nil || !strings.Contains(out, " responses=40 ") || !strings.Contains(out, "cross_account: seria bloqueado 3 vezes") ||
		!strings.Contains(out, "não entrou pelo login") || strings.Contains(out, "ALARME") || strings.Contains(out, "AVISO") {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err = show("", now.Add(2*time.Hour)); err != nil || !strings.Contains(out, "AVISO") || !strings.Contains(out, "ALARME: x") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err = show("outra", now); err == nil {
		t.Fatal("unknown application must be an error")
	}
}
