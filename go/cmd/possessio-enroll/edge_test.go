// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pki"
)

const envoyID = "spiffe://example.org/possessio/envoy"

func edgeCaller(t *testing.T, id string) *x509.Certificate {
	t.Helper()
	c := &x509.Certificate{}
	if id != "" {
		u, err := url.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		c.URIs = []*url.URL{u}
	}
	return c
}

// edgeReq monta um pedido que chegou pelo TLS da borda (caller) com os cabeçalhos dados.
func edgeReq(caller *x509.Certificate, headers ...string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://enroll/v1/enroll/renew", nil)
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
	if caller != nil {
		r.TLS.PeerCertificates = []*x509.Certificate{caller}
		r.TLS.VerifiedChains = [][]*x509.Certificate{{caller}}
	}
	for _, h := range headers {
		r.Header.Add(deviceCertHeader, h)
	}
	return r
}

type seen struct {
	called bool
	x5t    *x509.Certificate
	header string
}

func (s *seen) ServeHTTP(_ http.ResponseWriter, r *http.Request) {
	s.called = true
	s.header = r.Header.Get(deviceCertHeader)
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		s.x5t = r.TLS.VerifiedChains[0][0]
	}
}

// %DOWNSTREAM_PEER_CERT% do Envoy: PEM codificado como URL.
func envoyPEM(c *x509.Certificate) string {
	return url.PathEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})))
}

// BK-CD78; ST-1173: atrás da borda só a borda conecta, o certificado do aparelho do cabeçalho é conferido de novo
// contra a CA de aparelhos e só então a camada HTTP o enxerga; certificado de outra CA, cabeçalho repetido ou outro
// chamador são recusados.
func TestBehindEdgeTrustsOnlyTheEdgeAndRechecksTheDeviceCertificate(t *testing.T) {
	c, k, _ := testCA(t, t.TempDir(), 0o400)
	iss, _, devices, err := issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file",
		"POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE": c, "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": k}), pki.DefaultDeviceProfile(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := issueOne(t, iss, now)
	c2, k2, _ := testCA(t, t.TempDir(), 0o400)
	iss2, _, _, err := issuerFrom(false, envMap(map[string]string{"POSSESSIO_ENROLL_CA": "file",
		"POSSESSIO_ENROLL_DEVICE_CA_CERT_FILE": c2, "POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE": k2}), pki.DefaultDeviceProfile(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	foreign := issueOne(t, iss2, now)

	run := func(r *http.Request) (*httptest.ResponseRecorder, *seen) {
		s := &seen{}
		w := httptest.NewRecorder()
		behindEdge{caller: envoyID, devices: devices, clock: func() time.Time { return now }, next: s}.ServeHTTP(w, r)
		return w, s
	}
	w, s := run(edgeReq(edgeCaller(t, envoyID), envoyPEM(leaf)))
	if w.Code != 200 || !s.called || s.x5t == nil || !s.x5t.Equal(leaf) || s.header != "" {
		t.Fatalf("certificado válido: %d %+v", w.Code, s)
	}
	for _, h := range [][]string{nil, {"-"}, {""}} {
		w, s = run(edgeReq(edgeCaller(t, envoyID), h...))
		if w.Code != 200 || !s.called || s.x5t != nil || s.header != "" {
			t.Fatalf("sem certificado %q: %d %+v", h, w.Code, s)
		}
	}
	for name, r := range map[string]*http.Request{
		"outra CA":           edgeReq(edgeCaller(t, envoyID), envoyPEM(foreign)),
		"lixo":               edgeReq(edgeCaller(t, envoyID), "%%%"),
		"não é certificado":  edgeReq(edgeCaller(t, envoyID), url.PathEscape("-----BEGIN X-----\nAAAA\n-----END X-----\n")),
		"dois blocos":        edgeReq(edgeCaller(t, envoyID), envoyPEM(leaf)+envoyPEM(leaf)),
		"grande demais":      edgeReq(edgeCaller(t, envoyID), envoyPEM(leaf)+strings.Repeat("%0A", maxDeviceCertHeader/3+1)),
		"cabeçalho repetido": edgeReq(edgeCaller(t, envoyID), envoyPEM(leaf), envoyPEM(leaf)),
		"outro chamador":     edgeReq(edgeCaller(t, "spiffe://example.org/possessio/gate"), envoyPEM(leaf)),
		"sem SPIFFE":         edgeReq(edgeCaller(t, ""), envoyPEM(leaf)),
		"sem TLS do cliente": edgeReq(nil, envoyPEM(leaf)),
	} {
		w, s := run(r)
		if w.Code < 400 || s.called {
			t.Fatalf("%s: %d chamou=%v", name, w.Code, s.called)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "https://enroll/v1/enroll", nil)
	if w, s := run(r); w.Code != http.StatusForbidden || s.called {
		t.Fatalf("sem TLS: %d", w.Code)
	}
}

// BK-CD78: atrás da borda o TLS exige o certificado de cliente, só 1.3.
func TestEdgeTLSRequiresClientCertificate(t *testing.T) {
	c := edgeTLS(x509.NewCertPool())
	if c.ClientAuth != tls.RequireAndVerifyClientCert || c.MinVersion != tls.VersionTLS13 || c.ClientCAs == nil {
		t.Fatalf("%+v", c)
	}
}
