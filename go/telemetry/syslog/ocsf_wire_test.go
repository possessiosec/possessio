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
func TestOCSFDeliveryOverMutualTLS(t *testing.T) {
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
	e := sample()
	e.Outcome, e.Reason = "allow", ""
	e.Attrs = map[string]any{"decision": "allow", "method": "GET", "status": int64(200)}
	if !s.Offer(e) {
		t.Fatal("sender did not accept the event")
	}
	got := rc.wait(t, 1)[0]
	_, body, ok := strings.Cut(got, "] ")
	if !ok {
		t.Fatalf("missing syslog structured-data delimiter: %q", got)
	}
	var event struct {
		ClassUID int `json:"class_uid"`
		Metadata struct {
			Version string `json:"version"`
		} `json:"metadata"`
		HTTPResponse struct {
			Code int `json:"code"`
		} `json:"http_response"`
	}
	if err := json.Unmarshal([]byte(body), &event); err != nil {
		t.Fatalf("received body is not JSON: %v", err)
	}
	if event.ClassUID != 4002 || event.Metadata.Version != OCSFVersion || event.HTTPResponse.Code != 200 {
		t.Fatalf("received unexpected OCSF event: %+v", event)
	}
	rc.mu.Lock()
	peers := strings.Join(rc.peers, ",")
	rc.mu.Unlock()
	if peers != "telemetry-1" {
		t.Fatalf("unexpected authenticated client: %q", peers)
	}
}
