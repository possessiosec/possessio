// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type pki struct {
	caKey  any
	ca     *x509.Certificate
	caPool *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	k := newKey(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "infra CA de teste"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(nil, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &pki{caKey: k, ca: ca, caPool: pool}
}

func (p *pki) leaf(t *testing.T, subject pkix.Name, client bool, dns ...string) tls.Certificate {
	k := newKey(t)
	usage := x509.ExtKeyUsageServerAuth
	if client {
		usage = x509.ExtKeyUsageClientAuth
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: subject, DNSNames: dns,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(nil, tpl, p.ca, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
}

func mtlsServer(t *testing.T, p *pki, h http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{p.leaf(t, pkix.Name{CommonName: "cp"}, false, "127.0.0.1", "localhost")},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.caPool, MinVersion: tls.VersionTLS12}
	srv.TLS.Certificates[0].Leaf.IPAddresses = nil
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// BK-R10: o gate puxa por HTTPS com mTLS; a org vem do certificado do gate, nunca de um campo da requisição.
func TestFetcherPullsWithMTLSAndDerivesOrgFromCertificate(t *testing.T) {
	p := newPKI(t)
	var seenOrg atomic.Value
	var query atomic.Value
	srv := mtlsServer(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOrg.Store(r.TLS.PeerCertificates[0].Subject.Organization[0])
		query.Store(r.URL.RawQuery + r.Header.Get("x-org"))
		_, _ = w.Write([]byte(`{"payload":"x","signatures":[]}`))
	}))
	cert := p.leaf(t, pkix.Name{CommonName: "gate-01", Organization: []string{"acme"}}, true)
	f, err := NewHTTPFetcher(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)+"/v1/bundle", cert, p.caPool)
	if err != nil {
		t.Fatal(err)
	}
	if f.Org() != "acme" {
		t.Fatalf("org %q", f.Org())
	}
	b, err := f.Fetch(context.Background())
	if err != nil || string(b) != `{"payload":"x","signatures":[]}` {
		t.Fatalf("%q %v", b, err)
	}
	if seenOrg.Load() != "acme" || query.Load() != "" {
		t.Fatalf("o gate mandou a org fora do certificado: %v", query.Load())
	}
}

func TestOrgFromCertificateRules(t *testing.T) {
	p := newPKI(t)
	for _, tc := range []struct {
		orgs []string
		ok   bool
	}{{[]string{"acme"}, true}, {nil, false}, {[]string{"acme", "globex"}, false}, {[]string{"Acme Corp"}, false}, {[]string{""}, false}} {
		c := p.leaf(t, pkix.Name{CommonName: "gate", Organization: tc.orgs}, true)
		org, err := OrgFromCertificate(c.Leaf)
		if (err == nil) != tc.ok {
			t.Fatalf("%v: org=%q err=%v", tc.orgs, org, err)
		}
	}
}

func TestFetcherRefusesPlainHTTPRedirectsBigAndErrors(t *testing.T) {
	p := newPKI(t)
	cert := p.leaf(t, pkix.Name{CommonName: "gate", Organization: []string{"acme"}}, true)
	if _, err := NewHTTPFetcher("http://localhost/v1/bundle", cert, p.caPool); err == nil {
		t.Fatal("aceitou http://")
	}
	nocert := p.leaf(t, pkix.Name{CommonName: "gate"}, true)
	if _, err := NewHTTPFetcher("https://localhost/v1/bundle", nocert, p.caPool); err == nil {
		t.Fatal("aceitou certificado sem org")
	}
	for name, h := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.com/", http.StatusFound)
		},
		"status": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"big":    func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, MaxBundleBytes+1)) },
	} {
		srv := mtlsServer(t, p, h)
		f, err := NewHTTPFetcher(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), cert, p.caPool)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Fetch(context.Background()); err == nil {
			t.Fatalf("%s: aceitou", name)
		}
	}
	// servidor fora da CA fixada
	other := newPKI(t)
	srv := mtlsServer(t, other, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	f, _ := NewHTTPFetcher(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), cert, p.caPool)
	if _, err := f.Fetch(context.Background()); err == nil {
		t.Fatal("aceitou servidor de outra CA")
	}
}
