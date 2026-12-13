// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/collector"
)

type nopSink struct{}

func (nopSink) Accepted(collector.Result) {}
func (nopSink) Refused(error)             {}

// pki returns a CA pool and a client certificate it issued.
func pki(t *testing.T) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "infra-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "web-01"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// start runs the collector's real handler behind real TLS, as main does.
func start(t *testing.T, pool *x509.CertPool, enroll bool) *httptest.Server {
	t.Helper()
	auth := tls.RequireAndVerifyClientCert
	var enrollH, renewH http.Handler
	if enroll {
		auth = tls.VerifyClientCertIfGiven
		enrollH = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
		renewH = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) })
	}
	srv := httptest.NewUnstartedServer(serverHandler(collector.NewVerifier(), nopSink{}, t.TempDir(), "", enrollH, renewH))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: auth, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func client(srv *httptest.Server, cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, Proxy: nil}, Timeout: 5 * time.Second}
}

func status(t *testing.T, c *http.Client, method, url string) int {
	t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewReader([]byte("{}")))
	res, err := c.Do(req)
	if err != nil {
		return 0 // the TLS handshake itself was refused
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res.StatusCode
}

// Deny by default (BK-AE07): without a client certificate nothing answers but
// /v1/enroll, and only when enrollment is on; with one, the routes work.
func TestClientCertificateDenyByDefault(t *testing.T) {
	pool, cert := pki(t)
	paths := []struct{ method, path string }{{"POST", "/v1/envelopes"}, {"GET", "/v1/fence/commands?host=web-01&after=0"}, {"GET", "/v1/nothing-here"}, {"GET", "/"}}

	off := start(t, pool, false)
	anon := client(off, nil)
	for _, p := range append(paths, struct{ method, path string }{"POST", "/v1/enroll"}) {
		if c := status(t, anon, p.method, off.URL+p.path); c != 0 {
			t.Errorf("enrollment off, no certificate, %s %s answered %d (TLS must refuse)", p.method, p.path, c)
		}
	}
	if c := status(t, client(off, &cert), "POST", off.URL+"/v1/envelopes"); c != http.StatusUnprocessableEntity {
		t.Errorf("enrollment off, with certificate: %d", c)
	}
	if c := status(t, client(off, &cert), "POST", off.URL+"/v1/enroll"); c != http.StatusNotFound {
		t.Errorf("enrollment off must not serve /v1/enroll: %d", c)
	}

	on := start(t, pool, true)
	anon = client(on, nil)
	for _, p := range paths {
		if c := status(t, anon, p.method, on.URL+p.path); c != http.StatusUnauthorized {
			t.Errorf("enrollment on, no certificate, %s %s: %d, want 401", p.method, p.path, c)
		}
	}
	if c := status(t, anon, "POST", on.URL+"/v1/enroll"); c != http.StatusTeapot {
		t.Errorf("enrollment on, no certificate, /v1/enroll: %d", c)
	}
	for _, sneaky := range []string{"/v1/enroll/", "/v1/enroll/../envelopes", "/V1/ENROLL", "/v1%2Fenroll", "/v1/%65nroll", "/v1/enroll%2F"} {
		if c := status(t, anon, "POST", on.URL+sneaky); c == http.StatusTeapot || c == http.StatusUnprocessableEntity {
			t.Errorf("enrollment on, no certificate, %s reached a handler: %d", sneaky, c)
		}
	}
	withCert := client(on, &cert)
	if c := status(t, withCert, "POST", on.URL+"/v1/envelopes"); c != http.StatusUnprocessableEntity {
		t.Errorf("enrollment on, with certificate: %d", c)
	}
	// Renewal (BK-AE09) stays behind the check: it needs the certificate it renews.
	if c := status(t, anon, "POST", on.URL+"/v1/enroll/renew"); c != http.StatusUnauthorized {
		t.Errorf("enrollment on, no certificate, /v1/enroll/renew: %d, want 401", c)
	}
	if c := status(t, withCert, "POST", on.URL+"/v1/enroll/renew"); c != http.StatusAccepted {
		t.Errorf("enrollment on, with certificate, /v1/enroll/renew: %d", c)
	}
}

func TestEnrollCAKeyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(key, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	loose, _ := strconv.ParseUint("640", 8, 32) // the unsafe mode this test sets on purpose
	if err := os.Chmod(key, os.FileMode(loose)); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCA(filepath.Join(dir, "ca.crt"), key); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("group-readable CA key accepted: %v", err)
	}
}
