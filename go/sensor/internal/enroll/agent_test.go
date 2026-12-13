// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The sensor side end to end over TLS with the collector's key pin: request,
// wait while pending, approval, certificate written for the sensor's own key.
func TestAgentEnrollsOverPinnedTLS(t *testing.T) {
	r := newRig(t, true)
	r.now = time.Now()
	srv := httptest.NewTLSServer(r.h)
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	code, _ := NewCode()
	_ = r.dir.WriteCode(code, Code{Expires: time.Now().Add(time.Hour).Unix()})
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	var out bytes.Buffer
	polls := 0
	err := Enroll(AgentOptions{Collector: srv.URL, Code: code, ID: "web-01", Pub: pub, ClientKey: filepath.Join(dir, "client.key"),
		ClientCert: filepath.Join(dir, "client.crt"), OS: "linux", Arch: "amd64", Wait: time.Minute, Every: time.Millisecond,
		HTTP: PinnedClient(pin[:]), Out: &out,
		Sleep: func(time.Duration) {
			polls++
			if polls == 2 { // the admin approves in the console while the sensor waits
				if err := r.dir.Decide("web-01", "operador", true); err != nil {
					t.Error(err)
				}
				r.col.Apply()
			}
		}})
	if err != nil {
		t.Fatalf("%v (%s)", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "client.crt")); err != nil {
		t.Fatal("certificate not written")
	}
	if !bytes.Equal(r.reg["web-01"], pub) {
		t.Fatal("key not registered")
	}
	// A wrong pin never talks to the collector.
	bad := sha256.Sum256([]byte("other"))
	err = Enroll(AgentOptions{Collector: srv.URL, Code: code, ID: "web-02", Pub: pub, ClientKey: filepath.Join(dir, "c2.key"),
		ClientCert: filepath.Join(dir, "c2.crt"), Wait: time.Second, Every: time.Millisecond, HTTP: PinnedClient(bad[:]), Out: &out, Sleep: func(time.Duration) {}})
	if err == nil {
		t.Fatal("wrong pin accepted")
	}
}
