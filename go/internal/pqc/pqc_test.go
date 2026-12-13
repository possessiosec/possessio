// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pqc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

// BK-PQ02: M' da RFC 10073 §3.2.
func TestRepresentativeLayout(t *testing.T) {
	// RFC 10073 §3: Prefix is "CompositeAlgorithmSignatures2025" in ASCII.
	if hex.EncodeToString([]byte(prefix)) != "436f6d706f73697465416c676f726974686d5369676e61747572657332303235" {
		t.Fatal("prefix bytes")
	}
	m, err := representative([]byte("abc"), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	ph := sha512.Sum512([]byte("abc"))
	want := append(append(append([]byte(prefix+label), 3), "ctx"...), ph[:]...)
	if !bytes.Equal(m, want) {
		t.Fatal("M' layout")
	}
	if _, err := representative(nil, string(make([]byte, 256))); !errors.Is(err, ErrContext) {
		t.Fatal("ctx > 255 must fail")
	}
}

// BK-PQ02, ST-732, ST-733: as duas metades têm de valer; uma metade forjada sozinha não passa.
func TestSignVerify(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("policy bundle v7")
	sig, err := k.Sign(msg, "possessio/test")
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize || len(k.Public().Bytes()) != PublicKeySize || len(k.Bytes()) != PrivateKeySize {
		t.Fatal("sizes")
	}
	if !Verify(k.Public(), msg, "possessio/test", sig) {
		t.Fatal("valid signature refused")
	}
	// Each component is checked independently against M' (RFC 10073 §3.3).
	m, _ := representative(msg, "possessio/test")
	if mldsa.Verify(k.Public().ml, m, sig[:mldsaSig], &mldsa.Options{Context: label}) != nil || !ed25519.Verify(k.Public().ed, m, sig[mldsaSig:]) {
		t.Fatal("components")
	}
	for name, bad := range map[string]func() ([]byte, []byte, string){
		"other message":       func() ([]byte, []byte, string) { return []byte("policy bundle v8"), sig, "possessio/test" },
		"other context":       func() ([]byte, []byte, string) { return msg, sig, "possessio/other" },
		"ml-dsa half flipped": func() ([]byte, []byte, string) { s := bytes.Clone(sig); s[10] ^= 1; return msg, s, "possessio/test" },
		"ed25519 half flipped": func() ([]byte, []byte, string) {
			s := bytes.Clone(sig)
			s[mldsaSig+3] ^= 1
			return msg, s, "possessio/test"
		},
		"truncated": func() ([]byte, []byte, string) { return msg, sig[:SignatureSize-1], "possessio/test" },
		// A classical-only signature (downgrade, BK-PQ03) has no path.
		"ed25519 alone": func() ([]byte, []byte, string) { return msg, ed25519.Sign(k.ed, msg), "possessio/test" },
		"ed25519 over M' with zeroed ml-dsa": func() ([]byte, []byte, string) {
			return msg, append(make([]byte, mldsaSig), sig[mldsaSig:]...), "possessio/test"
		},
	} {
		m, s, c := bad()
		if Verify(k.Public(), m, c, s) {
			t.Fatalf("%s accepted", name)
		}
	}
	other, _ := GenerateKey()
	if Verify(other.Public(), msg, "possessio/test", sig) {
		t.Fatal("other key accepted")
	}
	if Verify(nil, msg, "possessio/test", sig) {
		t.Fatal("nil key accepted")
	}
}

// BK-PQ03: chave de tamanho errado é recusada.
func TestKeyEncoding(t *testing.T) {
	k, _ := GenerateKey()
	k2, err := NewPrivateKey(k.Bytes())
	if err != nil || !k2.Public().Equal(k.Public()) {
		t.Fatal("private round trip")
	}
	p, err := NewPublicKey(k.Public().Bytes())
	if err != nil || !p.Equal(k.Public()) {
		t.Fatal("public round trip")
	}
	sig, _ := k2.Sign([]byte("m"), "")
	if !Verify(p, []byte("m"), "", sig) {
		t.Fatal("decoded keys disagree")
	}
	if _, err := NewPublicKey(make([]byte, 32)); err == nil {
		t.Fatal("classical key accepted as composite")
	}
	if _, err := NewPrivateKey(make([]byte, 32)); err == nil {
		t.Fatal("short seed accepted")
	}
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqc.test"}, DNSNames: []string{"pqc.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// handshake runs one TLS handshake over loopback TCP (buffered, so the
// server's post-handshake tickets never block) and returns the client's state
// and both errors.
func handshake(srv, cli *tls.Config) (tls.ConnectionState, error, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return tls.ConnectionState{}, err, err
	}
	defer func() { _ = ln.Close() }()
	se := make(chan error, 1)
	go func() {
		a, err := ln.Accept()
		if err != nil {
			se <- err
			return
		}
		defer func() { _ = a.Close() }()
		_ = a.SetDeadline(time.Now().Add(30 * time.Second))
		se <- tls.Server(a, srv).Handshake()
	}()
	b, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return tls.ConnectionState{}, err, err
	}
	defer func() { _ = b.Close() }()
	_ = b.SetDeadline(time.Now().Add(30 * time.Second))
	c := tls.Client(b, cli)
	ce := c.Handshake()
	if ce != nil {
		_ = b.Close() // o erro que importa é o do handshake
	}
	return c.ConnectionState(), ce, <-se
}

// BK-PQ01, ST-730.
func TestStrictNegotiatesHybrid(t *testing.T) {
	cert, pool := selfSigned(t)
	srv := Strict(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool})
	cli := Strict(&tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: "pqc.test"})
	cs, ce, se := handshake(srv, cli)
	if ce != nil || se != nil {
		t.Fatal(ce, se)
	}
	if cs.CurveID != tls.X25519MLKEM768 || cs.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated %v version %x", cs.CurveID, cs.Version)
	}
	if g, ok := Group(cs); !ok || g == "" {
		t.Fatal("Group")
	}
}

// BK-PQ01, BK-PQ04, ST-731.
func TestStrictRefusesClassicalPeer(t *testing.T) {
	cert, pool := selfSigned(t)
	srv := Strict(&tls.Config{Certificates: []tls.Certificate{cert}})
	// A peer that offers only classical groups, or only TLS 1.2, cannot connect.
	for name, cli := range map[string]*tls.Config{
		"classical groups": {RootCAs: pool, ServerName: "pqc.test", CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		"tls 1.2 only":     {RootCAs: pool, ServerName: "pqc.test", MaxVersion: tls.VersionTLS12},
	} {
		if _, ce, se := handshake(srv, cli); ce == nil && se == nil {
			t.Fatalf("%s: handshake succeeded", name)
		}
	}
	// And a strict client refuses a classical server.
	plain := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519}}
	if _, ce, _ := handshake(plain, Strict(&tls.Config{RootCAs: pool, ServerName: "pqc.test"})); ce == nil {
		t.Fatal("strict client accepted classical server")
	}
}

// BK-PQ04, ST-731: o grupo negociado é conferido depois do handshake.
func TestStrictCheckFailsClosed(t *testing.T) {
	called := false
	cfg := Strict(&tls.Config{VerifyConnection: func(tls.ConnectionState) error { called = true; return nil }})
	if err := cfg.VerifyConnection(tls.ConnectionState{CurveID: tls.X25519}); !errors.Is(err, ErrDowngrade) {
		t.Fatal("classical group passed the check")
	}
	if called {
		t.Fatal("caller check ran after a downgrade")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{CurveID: tls.SecP256r1MLKEM768}); err != nil || !called {
		t.Fatal("hybrid group refused or caller check skipped")
	}
}

// BK-PQ05, ST-739.
func TestPreferKeepsClassicalFallback(t *testing.T) {
	cert, pool := selfSigned(t)
	srv := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.CurveP256}}
	cs, ce, se := handshake(srv, Prefer(&tls.Config{RootCAs: pool, ServerName: "pqc.test"}))
	if ce != nil || se != nil || cs.CurveID != tls.CurveP256 {
		t.Fatal("prefer must still reach an old peer", ce, se, cs.CurveID)
	}
	cs, ce, se = handshake(&tls.Config{Certificates: []tls.Certificate{cert}}, Prefer(&tls.Config{RootCAs: pool, ServerName: "pqc.test"}))
	if ce != nil || se != nil || !IsHybrid(cs.CurveID) {
		t.Fatal("prefer must pick hybrid with a modern peer", cs.CurveID)
	}
}

// BK-PQ03, BK-PQ04, ST-734.
func TestKeyBoundAndRatchet(t *testing.T) {
	k, _ := GenerateKey()
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	classic := ClassicKey(edPriv.Public().(ed25519.PublicKey))
	msg := []byte("checkpoint")
	hsig, _ := k.Sign(msg, "ctx")
	csig := ed25519.Sign(edPriv, msg)
	if !VerifyKey(k.Public(), msg, "ctx", hsig) || !VerifyKey(classic, msg, "ctx", csig) {
		t.Fatal("each key must verify its own algorithm")
	}
	// The composite key never checks a classical signature, whatever the artifact claims.
	if VerifyKey(k.Public(), msg, "ctx", csig) || VerifyKey(classic, msg, "ctx", hsig) || VerifyKey(nil, msg, "", csig) {
		t.Fatal("cross-algorithm accepted")
	}
	for _, n := range []int{0, 31, 33, 64, PublicKeySize - 1} {
		if _, err := ParseKey(make([]byte, n)); err == nil {
			t.Fatalf("ParseKey accepted %d bytes", n)
		}
	}
	if pk, err := ParseKey(k.Public().Bytes()); err != nil || !pk.Hybrid() {
		t.Fatal("ParseKey composite")
	}
	if pk, err := ParseKey(classic); err != nil || pk.Hybrid() {
		t.Fatal("ParseKey classic")
	}
	var r Ratchet
	if !r.Allow(classic) || !r.Allow(k.Public()) || r.Hybrid() {
		t.Fatal("fresh ratchet")
	}
	r.Verified(classic)
	if r.Hybrid() {
		t.Fatal("classical moved the ratchet")
	}
	r.Verified(k.Public())
	if r.Allow(classic) || !r.Allow(k.Public()) || !r.Hybrid() {
		t.Fatal("ratchet must refuse classical after hybrid")
	}
	strict := Ratchet{RequireHybrid: true}
	if strict.Allow(classic) || strict.Allow(nil) {
		t.Fatal("RequireHybrid must refuse classical")
	}
}
