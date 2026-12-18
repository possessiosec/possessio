// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"possessiosec.com/possessio/go/adapter/core"
	"strings"
	"testing"
	"time"
)

func TestRFC9440LocalCalloutWithEphemeralCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(1800000000, 0), NotAfter: time.Unix(1800003600, 0)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"method": "GET", "path": "/", "authority": "api.example.com", "headers": map[string][]string{"client-cert": {":synthetic:"}, "client-cert-chain": {":synthetic-chain:"}, "x-forwarded-client-cert": {"Hash=synthetic"}}, "tls": map[string]any{"clientCertificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGate{d: denyProof}
	s := &Server{Adapter: &core.Adapter{Gate: f}, Callers: core.Callers{Edge: map[string]bool{"edge": true}, Loopback: "edge"}}
	req := httptest.NewRequest("POST", "http://example.com/v1/check", strings.NewReader(string(body)))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if f.seen == nil || !f.seen.EdgeCaller {
		t.Fatal("trusted local caller missing")
	}
	values := f.seen.Headers["client-cert"]
	want := ":" + base64.StdEncoding.EncodeToString(der) + ":"
	if len(values) != 1 || values[0] != want {
		t.Fatalf("certificate changed: %v", values)
	}
	if len(f.seen.Headers["client-cert-chain"]) != 0 || len(f.seen.Headers["x-forwarded-client-cert"]) != 0 {
		t.Fatal("client certificate headers retained")
	}
	var result map[string]any
	if err = json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result["status"] != float64(401) || result["decision"] != "deny" {
		t.Fatal("gate decision changed")
	}
}

func TestDeclaredHashSourceIsolation(t *testing.T) {
	for _, source := range []string{"rfc9440", "xfcc"} {
		t.Run(source, func(t *testing.T) {
			f := &fakeGate{d: denyProof}
			s := &Server{Adapter: &core.Adapter{Gate: f, CertificateSource: source}, Callers: core.Callers{Edge: map[string]bool{"edge": true}, Loopback: "edge"}}
			body, err := json.Marshal(map[string]any{"method": "GET", "path": "/", "headers": map[string][]string{"client-cert": {":synthetic:"}, "client-cert-chain": {":synthetic-chain:"}, "x-forwarded-client-cert": {"Hash=synthetic"}}, "tls": map[string]string{"clientCertSha256": strings.Repeat("ab", 32)}})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", "http://example.com/v1/check", strings.NewReader(string(body)))
			req.RemoteAddr = "127.0.0.1:1234"
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code != 200 || f.seen == nil {
				t.Fatalf("%d %s", rec.Code, rec.Body.String())
			}
			for _, name := range []string{"client-cert", "client-cert-chain"} {
				if len(f.seen.Headers[name]) != 0 {
					t.Fatalf("unexpected %s", name)
				}
			}
			got := f.seen.Headers["x-forwarded-client-cert"]
			if source == "xfcc" {
				if len(got) != 1 || got[0] != "Hash="+strings.Repeat("ab", 32) {
					t.Fatalf("hash changed: %v", got)
				}
			} else if len(got) != 0 {
				t.Fatal("RFC9440 retained hash header")
			}
		})
	}
}
