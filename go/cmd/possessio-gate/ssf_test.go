// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

// BK-RV01: sem POSSESSIO_SSF_CONFIG nada sobe; com push, receptor e handler; com poll, receptor e laço.
func TestSSFSetup(t *testing.T) {
	clock := time.Now
	none := func(string) (string, bool) { return "", false }
	if r, h, p, m, err := ssfSetup(none, clock, server.NewMemoryReplayCache(clock), "https://idp", nil); r != nil || h != nil || p != nil || m != nil || err != nil {
		t.Fatal("sem variável subiu algo")
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	jwks := `"jwks":{"keys":[]}`
	push := write("push.json", `{"issuer":"https://idp","audience":"g",`+jwks+`,"delivery":"urn:ietf:rfc:8935"}`)
	r, h, p, _, err := ssfSetup(func(string) (string, bool) { return push, true }, clock, server.NewMemoryReplayCache(clock), "https://idp", nil)
	if err != nil || r == nil || h == nil || p != nil {
		t.Fatalf("push: %v %v %v %v", r != nil, h != nil, p != nil, err)
	}
	poll := write("poll.json", `{"issuer":"https://idp","audience":"g",`+jwks+`,"delivery":"urn:ietf:rfc:8936","pollEndpoint":"https://idp/poll","pollTokenFile":"/nada"}`)
	r, h, p, _, err = ssfSetup(func(string) (string, bool) { return poll, true }, clock, server.NewMemoryReplayCache(clock), "https://idp", nil)
	if err != nil || r == nil || h != nil || p == nil {
		t.Fatalf("poll: %v %v %v %v", r != nil, h != nil, p != nil, err)
	}
	bad := write("bad.json", `{"issuer":"https://idp"}`)
	if _, _, _, _, err := ssfSetup(func(string) (string, bool) { return bad, true }, clock, server.NewMemoryReplayCache(clock), "", nil); err == nil {
		t.Fatal("aceitou arquivo incompleto")
	}
}

type evRec struct{ ev []gate.Event }

func (e *evRec) Event(x gate.Event) { e.ev = append(e.ev, x) }

// BK-RV13: com silenceAlarmSeconds, o monitor sobe e o alarme vira evento de auditoria (vai ao SIEM).
func TestSSFSetupMonitor(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	p := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(p, []byte(`{"issuer":"https://idp","audience":"g","jwks":{"keys":[]},"delivery":"urn:ietf:rfc:8935","silenceAlarmSeconds":60}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &evRec{}
	_, _, _, m, err := ssfSetup(func(string) (string, bool) { return p, true }, clock, server.NewMemoryReplayCache(clock), "https://idp", rec)
	if err != nil || m == nil {
		t.Fatalf("monitor: %v %v", m != nil, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m(ctx); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	now = now.Add(2 * time.Minute)
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { m(ctx); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if len(rec.ev) != 1 || rec.ev[0].Kind != "ssf-alarm" || rec.ev[0].Fields["alarm"] != "silence" || rec.ev[0].Fields["state"] != "open" {
		t.Fatalf("evento: %+v", rec.ev)
	}
}
