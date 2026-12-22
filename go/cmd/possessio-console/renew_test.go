// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// BK-T87: the console picks up a renewed client certificate without a restart, and keeps the pair in use while the
// files on disk do not match. The pairs come from the installer's own CA script.
func TestTelemetryClientReloadsCertificate(t *testing.T) {
	for _, b := range []string{"bash", "openssl"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Fatal("no " + b)
		}
	}
	dir := t.TempDir()
	issue := func() (cert, key []byte) {
		if err := os.RemoveAll(filepath.Join(dir, "ca/console")); err != nil { // the script leaves the key read-only
			t.Fatal(err)
		}
		c := exec.Command("bash", "-c", `exec bash ../../../deploy/hardening/mtls/lab-ca.sh "$CA" console`) // the path goes by the environment
		c.Env = append(os.Environ(), "CA="+filepath.Join(dir, "ca"))
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		cert, err1 := r.ReadFile("ca/console/console.crt")
		key, err2 := r.ReadFile("ca/console/console.key")
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		return cert, key
	}
	put := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	c1, k1 := issue()
	c2, k2 := issue()
	tel, err := telemetryClient(options{telURL: "https://telemetry:9300", telCert: put("c", c1), telKey: put("k", k1), telCA: filepath.Join(dir, "ca/ca.crt")})
	if err != nil {
		t.Fatal(err)
	}
	tr := tel.Client.Transport.(*telemetryTransport)
	first, _ := tr.current()
	if again, err := tr.current(); err != nil || again != first {
		t.Fatal("unchanged files rebuilt the transport", err)
	}
	put("k", k2)
	if mid, err := tr.current(); err != nil || mid != first {
		t.Fatal("a half-written renewal replaced the pair in use", err)
	}
	put("c", c2)
	if now, err := tr.current(); err != nil || now == first {
		t.Fatal("renewed certificate not picked up", err)
	}
	if _, err := telemetryClient(options{telURL: "https://telemetry:9300", telCert: filepath.Join(dir, "none")}); err == nil {
		t.Fatal("started without the key and CA flags")
	}
	// Par que não casa na subida (renovação interrompida): a console sobe, a telemetria fica indisponível até o par valer.
	put("k2", k1)
	put("c2", c2)
	bad, err := telemetryClient(options{telURL: "https://telemetry:9300", telCert: filepath.Join(dir, "c2"), telKey: filepath.Join(dir, "k2"), telCA: filepath.Join(dir, "ca/ca.crt")})
	if err != nil || bad == nil {
		t.Fatal("a bad pair at start took the console down", err)
	}
	btr := bad.Client.Transport.(*telemetryTransport)
	if _, err := btr.current(); err == nil {
		t.Fatal("mismatched pair accepted")
	}
	put("k2", k2)
	if _, err := btr.current(); err != nil {
		t.Fatal("fixed pair not picked up", err)
	}
}
