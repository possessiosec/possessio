// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"possessio/sensor/internal/spool"
)

func cert(t *testing.T, cn string, server bool) (tls.Certificate, *x509.Certificate) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	if server {
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, c
}

func pin(c *x509.Certificate) []byte { h := sha256.Sum256(c.RawSubjectPublicKeyInfo); return h[:] }

type collector struct {
	got     [][]byte
	clients int
}

func server(t *testing.T, col *collector) (*httptest.Server, *x509.Certificate) {
	srvCert, parsed := cert(t, "collector", true)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no client cert", http.StatusUnauthorized)
			return
		}
		col.clients++
		b, _ := io.ReadAll(r.Body)
		col.got = append(col.got, b)
		if _, err := w.Write([]byte(`{"ok":true}`)); err != nil {
			t.Error(err)
		}
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAnyClientCert}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, parsed
}

func TestShipsWithClientCertAndPin(t *testing.T) {
	col := &collector{}
	s, srv := server(t, col)
	cli, _ := cert(t, "sensor", false)
	c := New(s.URL, cli, pin(srv))
	sp, _ := spool.Open(t.TempDir(), 1<<20)
	if err := sp.Put([]byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := sp.Put([]byte(`{"a":2}`)); err != nil {
		t.Fatal(err)
	}
	n, err := Flush(sp, c)
	if err != nil || n != 2 || sp.Len() != 0 || len(col.got) != 2 || string(col.got[1]) != `{"a":2}` {
		t.Fatalf("n=%d err=%v len=%d got=%q", n, err, sp.Len(), col.got)
	}
}

// NT-17 (BK-N62, BK-N23)
func TestNT17PinMismatchRefusedEnvelopeStays(t *testing.T) {
	col := &collector{}
	s, _ := server(t, col)
	cli, _ := cert(t, "sensor", false)
	_, wrong := cert(t, "other", true)
	c := New(s.URL, cli, pin(wrong))
	sp, _ := spool.Open(t.TempDir(), 1<<20)
	if err := sp.Put([]byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := Flush(sp, c); err == nil {
		t.Fatal("shipped to an unpinned collector")
	}
	if sp.Len() != 1 || len(col.got) != 0 {
		t.Fatalf("spool %d, collector got %d", sp.Len(), len(col.got))
	}
}

func TestOldTLSRefused(t *testing.T) {
	cli, _ := cert(t, "sensor", false)
	c := New("https://127.0.0.1:1", cli, make([]byte, 32))
	if c.tlsConfig().MinVersion < tls.VersionTLS12 {
		t.Fatal("TLS below 1.2 allowed")
	}
}

func TestPlainHTTPRefused(t *testing.T) {
	cli, _ := cert(t, "sensor", false)
	c := New("http://127.0.0.1:1", cli, make([]byte, 32))
	if err := c.Send([]byte("x")); err == nil {
		t.Fatal("sent over plain HTTP")
	}
}

// BK-N63: an envelope the collector refuses is dropped and counted, so it
// never blocks the envelopes behind it.
func TestRefusedEnvelopeDroppedAndCounted(t *testing.T) {
	srvCert, parsed := cert(t, "collector", true)
	var got []string
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if string(b) == "bad" {
			http.Error(w, `{"reason":"fork"}`, http.StatusUnprocessableEntity)
			return
		}
		got = append(got, string(b))
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAnyClientCert}
	s.StartTLS()
	defer s.Close()
	cli, _ := cert(t, "sensor", false)
	c := New(s.URL, cli, pin(parsed))
	sp, _ := spool.Open(t.TempDir(), 1<<20)
	if err := sp.Put([]byte("bad")); err != nil {
		t.Fatal(err)
	}
	if err := sp.Put([]byte("good")); err != nil {
		t.Fatal(err)
	}
	n, err := Flush(sp, c)
	if err != nil || n != 1 || c.Rejected() != 1 || sp.Len() != 0 || len(got) != 1 {
		t.Fatalf("n=%d err=%v rejected=%d len=%d got=%v", n, err, c.Rejected(), sp.Len(), got)
	}
}
