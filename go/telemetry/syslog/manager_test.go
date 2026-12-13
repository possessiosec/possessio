// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/secretref"
)

func TestManagerAppliesDestinationsAndWarnsPlaintext(t *testing.T) {
	san, _ := telemetry.NewSanitizer("tenant-a", bytes.Repeat([]byte{1}, 32), "h", &telemetry.Drops{})
	bus := telemetry.NewBus(telemetry.BusOptions{Queue: 64, Sanitizer: san})
	bus.Start()
	defer bus.Close()
	rc := startReceiver(t, "127.0.0.1:0", nil)
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer func() {
		if err := pc.Close(); err != nil {
			t.Error(err)
		}
	}()
	clock := time.Unix(1_800_000_000, 0)
	m := NewManager(bus, SenderOptions{Secrets: secretref.Mux{}, Lab: true, SpoolDir: t.TempDir(), MinBackoff: 10 * time.Millisecond, ProcID: "-"},
		func() time.Time { return clock })
	defer m.Close()
	tcp := Destination{ID: "tcp1", Enabled: true, Transport: "tcp", AllowPlaintext: true, Host: "127.0.0.1", Port: rc.port(), Format: "json"}
	off := Destination{ID: "off1", Enabled: false, Transport: "udp", AllowPlaintext: true, Host: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port}
	bad := Destination{ID: "bad1", Enabled: true, Transport: "udp", Host: "127.0.0.1", Port: 1}
	errs := m.Apply([]Destination{tcp, off, bad})
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "bad1") {
		t.Fatalf("erros: %v", errs)
	}
	if n := len(bus.Sinks()); n != 1 {
		t.Fatalf("só o destino ligado e válido vira sink: %d", n)
	}
	first := bus.Sinks()[0]
	m.Apply([]Destination{tcp})
	if bus.Sinks()[0] != first {
		t.Fatal("destino sem mudança não é recriado")
	}
	m.Tick()
	if err := m.Test("tcp1"); err != nil {
		t.Fatal(err)
	}
	if err := m.Test("nope"); err == nil {
		t.Fatal("teste de destino inexistente")
	}
	got := strings.Join(rc.wait(t, 2), "\n")
	if !strings.Contains(got, "telemetry.plaintext_destination") || !strings.Contains(got, `"type":"telemetry.test"`) {
		t.Fatalf("aviso de texto claro e teste: %s", got)
	}
	m.Tick() // menos de uma hora: sem novo aviso
	clock = clock.Add(61 * time.Minute)
	m.Tick()
	if n := strings.Count(strings.Join(rc.wait(t, 3), "\n"), `"type":"telemetry.plaintext_destination"`); n != 2 {
		t.Fatalf("aviso por hora: %d", n)
	}
	m.Apply(nil)
	if len(bus.Sinks()) != 0 {
		t.Fatal("remoção")
	}
}
