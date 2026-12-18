// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/url"
	"possessiosec.com/possessio/go/gate"
	"testing"
	"time"
)

func TestRFC9440EphemeralCertificateRoundTrip(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(1800000000, 0), NotAfter: time.Unix(1800003600, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	text := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for _, input := range []string{text, url.QueryEscape(text)} {
		f := &fakeGate{d: gate.Decision{Kind: "deny", Status: 401, Mode: "enforce"}}
		r := req(true)
		r.Cert = &ClientCert{PEM: input}
		v := (&Adapter{Gate: f}).Check(r)
		values := f.seen.Headers["client-cert"]
		if len(values) != 1 {
			t.Fatalf("header: %v", values)
		}
		value := values[0]
		if len(value) < 2 || value[0] != ':' || value[len(value)-1] != ':' {
			t.Fatal("not a byte sequence")
		}
		got, err := base64.StdEncoding.DecodeString(value[1 : len(value)-1])
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(got)
		if err != nil {
			t.Fatal(err)
		}
		if !parsed.Equal(certFromDER(t, der)) {
			t.Fatal("certificate changed")
		}
		if v.Status != 401 {
			t.Fatal("adapter changed gate decision")
		}
		if !contains(v.UpstreamRemove, "client-cert") {
			t.Fatal("certificate not stripped upstream")
		}
	}
}
func certFromDER(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
