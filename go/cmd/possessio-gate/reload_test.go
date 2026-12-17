// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

type events struct {
	mu  sync.Mutex
	all []gate.Event
}

func (e *events) Event(ev gate.Event) { e.mu.Lock(); e.all = append(e.all, ev); e.mu.Unlock() }

func (e *events) kinds() string {
	var k []string
	for _, ev := range e.all {
		k = append(k, ev.Kind)
	}
	return strings.Join(k, ",")
}

const reloadBase = `{"gate":{"issuer":"https://gate.internal.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"callers":[{"id":"edge-envoy","edge":true}],"defaultOrigin":"https://api.example.com","routes":`

func reloadFixture(t *testing.T, prod bool) (*reloader, *events, string) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	text := reloadBase + `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop"}]}`
	path := filepath.Join(t.TempDir(), "possessio-gate.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := gate.ParseConfig(text, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g := gate.New(cfg, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "gate-1", Priv: k})
	ev := &events{}
	return &reloader{path: path, gate: g, audit: ev, clock: clock, prod: prod, lastText: text}, ev, path
}

func TestReloaderSwapsAndAuditsModeChanges(t *testing.T) {
	r, ev, path := reloadFixture(t, true)
	if r.reloadNow() {
		t.Fatal("arquivo igual recarregou")
	}
	next := reloadBase + `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop","mode":"monitor","owner":"team",
"setAt":"2027-01-10T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z","changedBy":"maint@example.com"}]}`
	if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
	if !r.reloadNow() {
		t.Fatal("arquivo novo e válido não entrou")
	}
	if r.gate.Config().Routes[0].Mode != "monitor" {
		t.Fatal("configuração não trocou")
	}
	if ev.kinds() != "config-reload,config-mode" {
		t.Fatal(ev.kinds())
	}
	m := ev.all[1].Fields
	if m["route"] != "accounts" || m["from"] != "enforce" || m["to"] != "monitor" || m["changedBy"] != "maint@example.com" || m["owner"] != "team" ||
		m["expiresAt"] != "2027-01-20T00:00:00Z" {
		t.Fatalf("%+v", m)
	}
}

func TestReloaderKeepsLastValid(t *testing.T) {
	r, ev, path := reloadFixture(t, true)
	cur := r.gate.Config()
	for _, bad := range []string{`{`, reloadBase + `[{"id":"a","match":"/x/**","require":"nada"}]}`,
		reloadBase + `[{"id":"a","match":"/x/**","require":"dpop+device+mtls"}]}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if r.reloadNow() || r.gate.Config() != cur {
			t.Fatalf("aceitou %s", bad)
		}
	}
	if ev.kinds() != "config-alarm,config-alarm,config-alarm" {
		t.Fatal(ev.kinds())
	}
	_ = os.Remove(path)
	if r.reloadNow() || r.gate.Config() != cur {
		t.Fatal("arquivo sumido trocou a configuração")
	}
}

func TestReloaderLabAcceptsMutualTLSRouteWithoutDeviceCA(t *testing.T) {
	r, _, path := reloadFixture(t, false)
	if err := os.WriteFile(path, []byte(reloadBase+`[{"id":"a","match":"/x/**","require":"dpop+device+mtls"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !r.reloadNow() {
		t.Fatal("laboratório recusou rota mTLS sem a CA de aparelhos (BK-EX13)")
	}
}

func TestReloadEvery(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 60 * time.Second, "5": 5 * time.Second, "60": 60 * time.Second, "61": 60 * time.Second,
		"0": 60 * time.Second, "-1": 60 * time.Second, "x": 60 * time.Second} {
		if got := reloadEvery(envOf(map[string]string{"POSSESSIO_GATE_RELOAD_SECONDS": v})); got != want {
			t.Fatalf("%q: %s", v, got)
		}
	}
}

// Atualização com prazo de prova fora da faixa nova (dpop.maxAgeSeconds 1..300, skewSeconds 0..60): a recarga recusa,
// mantém a última válida, deixa alarme na trilha e diz no log qual valor e qual faixa.
func TestReloaderRefusesProofWindowOutOfRange(t *testing.T) {
	r, ev, path := reloadFixture(t, true)
	before := r.gate.Config().Hash
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	for _, dp := range []string{`"maxAgeSeconds":600`, `"skewSeconds":120`} {
		text := strings.Replace(reloadBase, `"callers"`, `"dpop":{`+dp+`},"callers"`, 1) + `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop"}]}`
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if r.reloadNow() {
			t.Fatalf("%s: arquivo fora da faixa entrou em vigor", dp)
		}
		if r.gate.Config().Hash != before {
			t.Fatalf("%s: a configuração em vigor mudou", dp)
		}
	}
	if ev.kinds() != "config-alarm,config-alarm" {
		t.Fatal(ev.kinds())
	}
	out := buf.String()
	for _, want := range []string{"config.DPOP_WINDOW", "dpop.maxAgeSeconds 600 fora de 1..300", "dpop.skewSeconds 120 fora de 0..60", "mantendo o último válido"} {
		if !strings.Contains(out, want) {
			t.Errorf("log sem %q: %s", want, out)
		}
	}
}
