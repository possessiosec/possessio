// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"crypto/tls"
	"encoding/json"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/telemetry"
)

// BK-T90, BK-T91: um evento no formato "ocsf" chega ao coletor pelo Sender real em TLS mútuo (CA fixada, nome do
// servidor conferido, certificado do cliente exigido e verificado), como JSON com classe 4002, a versão do esquema
// e o estado HTTP do evento.
func TestOCSFSchemaDeliveryThreeClasses(t *testing.T) {
	fixture := loadSchemaFixture(t)
	p := newPKI(t)
	srv, err := tls.X509KeyPair(p.srvCert, p.srvKey)
	if err != nil {
		t.Fatal(err)
	}
	rc := startReceiver(t, "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{srv}, ClientCAs: p.pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
	})
	dir := t.TempDir()
	d := Destination{
		ID: "ocsf-loopback", Transport: "tls", Host: "127.0.0.1", Port: rc.port(),
		ServerName: "siem.example.com", Format: "ocsf",
		CARef:         writeFile(t, dir, "ca.pem", p.caPEM),
		ClientCertRef: writeFile(t, dir, "client.pem", p.cliCert),
		ClientKeyRef:  writeFile(t, dir, "client.key", p.cliKey),
	}
	d.Defaults()
	s := senderFor(t, d, &telemetry.Drops{})
	for _, typ := range []string{"gate.decision", "waf.match", "mode.changed"} {
		e := sample()
		e.Type = typ
		e.Attrs = map[string]any{}
		if typ == "gate.decision" {
			e.Outcome = "allow"
			e.Attrs = map[string]any{"decision": "allow", "method": "GET", "status": int64(200)}
		}
		if typ == "waf.match" {
			e.Attrs = map[string]any{"interrupted": true}
		}
		if !s.Offer(e) {
			t.Fatal("sender rejected fixture")
		}
	}
	got := rc.wait(t, 3)
	classes := map[int]bool{}
	for _, wire := range got {
		_, body, ok := strings.Cut(wire, "] ")
		if !ok {
			t.Fatal("missing syslog framing")
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(body), &event); err != nil {
			t.Fatal(err)
		}
		if err := fixture.validateEvent(event); err != nil {
			t.Fatalf("class %v: %v", event["class_uid"], err)
		}
		classes[int(event["class_uid"].(float64))] = true
		for _, field := range []string{"severity_id", "status_id"} {
			original, exists := event[field]
			if !exists {
				continue
			}
			event[field] = "1"
			if fixture.validateEvent(event) == nil {
				t.Fatalf("class %v: string accepted for integer %s", event["class_uid"], field)
			}
			event[field] = original
		}
		bad := event["metadata"].(map[string]any)
		delete(bad, "version")
		if fixture.validateEvent(event) == nil {
			t.Fatal("missing required version accepted")
		}
	}
	if len(classes) != 3 || !classes[0] || !classes[2004] || !classes[4002] {
		t.Fatal(classes)
	}
	rc.mu.Lock()
	peers := strings.Join(rc.peers, ",")
	rc.mu.Unlock()
	if peers != "telemetry-1" {
		t.Fatalf("unexpected authenticated client: %q", peers)
	}
}
