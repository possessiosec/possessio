// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/relay"
)

func call(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := run(args, &o, &e)
	return c, o.String(), e.String()
}

func writeObs(t *testing.T, r relay.Record) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "obs.json")
	o, _, err := relay.OpenObservation(path, r.Identity, r.Since)
	if err != nil {
		t.Fatal(err)
	}
	for i := int64(0); i < r.Passed; i++ {
		o.Pass(r.Last)
	}
	if err := o.Flush(); err != nil {
		t.Fatal(err)
	}
	return path
}

// RY-T10 (ST-774; BK-RY23): check e serve block recusam sem observação suficiente (saída 3); o motivo de -accept-unobserved é exigido.
func TestBlockNeedsARecordedObservation(t *testing.T) {
	id := relay.Identity{Audience: "legado", Issuer: "https://gate.internal", Origin: "https://app.example.com"}
	now := time.Now()
	ok := writeObs(t, relay.Record{Identity: id, Since: now.Add(-48 * time.Hour), Last: now.Add(-time.Minute), Passed: 2})
	short := writeObs(t, relay.Record{Identity: id, Since: now.Add(-2 * time.Hour), Last: now.Add(-time.Minute), Passed: 2})
	none := writeObs(t, relay.Record{Identity: id, Since: now.Add(-48 * time.Hour), Last: now, Passed: 0})
	base := []string{"-origin", "https://app.example.com", "-audience", "legado"}
	if c, out, e := call(append([]string{"check", "-observation", ok}, base...)...); c != 0 || !strings.Contains(out, "2 passaram") {
		t.Fatalf("observação boa: %d %q %q", c, out, e)
	}
	for name, p := range map[string]string{"curta": short, "nada passou": none, "ausente": filepath.Join(t.TempDir(), "x.json")} {
		if c, _, e := call(append([]string{"check", "-observation", p}, base...)...); c != 3 {
			t.Fatalf("%s: check %d %q", name, c, e)
		}
	}
	jwks := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(jwks, []byte(`{"keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	serve := append([]string{"serve", "-mode", "block", "-upstream", "http://127.0.0.1:1", "-jwks", jwks, "-listen", "127.0.0.1:0",
		"-health", "", "-observation", short}, base...)
	if c, _, e := call(serve...); c != 3 || !strings.Contains(e, "block recusado") {
		t.Fatalf("serve block sem observação: %d %q", c, e)
	}
	if c, _, e := call(append([]string{"check", "-observation", ok, "-min-observe", "10m"}, base...)...); c != 2 {
		t.Fatalf("-min-observe abaixo de 1h: %d %q", c, e)
	}
	if c, _, _ := call("serve", "-mode", "block"); c != 2 {
		t.Fatalf("serve sem parâmetros: %d", c)
	}
	if c, _, _ := call("outra"); c != 2 {
		t.Fatalf("subcomando desconhecido: %d", c)
	}
}

func TestUpstreamTransportIsHTTP1WithoutProxy(t *testing.T) {
	tr, err := upstreamTransport(&url.URL{Scheme: "https", Host: "app.internal:8443"}, "")
	if err != nil || tr.Proxy != nil || tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || tr.TLSClientConfig.ServerName != "app.internal" {
		t.Fatalf("transporte: %+v %v", tr, err)
	}
	if _, err := upstreamTransport(&url.URL{Scheme: "http", Host: "app:80"}, "/x/ca.crt"); err == nil {
		t.Fatal("CA com destino http aceita")
	}
}
