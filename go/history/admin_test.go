// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/history"
)

type pki struct {
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPool *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &pki{ca: ca, caKey: k, caPool: pool}
}

func (p *pki) issue(t *testing.T, cn string, server bool) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if server {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// ST-407, BK-DH16: o endpoint administrativo só lê, exige certificado de cliente da CA com nome permitido e registra
// todo acesso (aceito ou não) na trilha de acesso antes de responder.
func TestAdminEndpoint(t *testing.T) {
	r := newRig(t, nil)
	for _, l := range decisions(rec("a-1", "dev-a", t0, "high")) {
		r.in.Decision(l)
	}
	r.clk.t = r.clk.t.Add(11 * time.Second)
	r.store.Flush()
	p := newPKI(t)
	srv := history.NewAdminServer(r.store, []string{"possessio-console"}, 0)
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{p.issue(t, "history", true)},
		ClientCAs: p.caPool, ClientAuth: tls.RequireAndVerifyClientCert}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	base := "https://" + ln.Addr().String()
	client := func(cn string) *http.Client {
		tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p.caPool}
		if cn != "" {
			tc.Certificates = []tls.Certificate{p.issue(t, cn, false)}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 5 * time.Second}
	}
	get := func(c *http.Client, method, path string) (int, string) {
		req, _ := http.NewRequest(method, base+path, nil)
		resp, err := c.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	console := client("possessio-console")
	subj := r.ring.Pseudonym("device", "dev-a")
	code, body := get(console, "GET", "/v1/timeline?subject="+url.QueryEscape(subj))
	if code != 200 || strings.Count(body, `"type":"history.request"`) != 1 {
		t.Fatalf("timeline %d %s", code, body)
	}
	code, body = get(console, "GET", "/v1/subjects")
	var subs []history.SubjectInfo
	if code != 200 || json.Unmarshal([]byte(body), &subs) != nil || len(subs) != 1 || subs[0].Subject != subj {
		t.Fatalf("subjects %d %s", code, body)
	}
	code, body = get(console, "GET", "/v1/holds")
	var holds []history.HoldInfo
	if code != 200 || json.Unmarshal([]byte(body), &holds) != nil || len(holds) != 1 {
		t.Fatalf("holds %d %s", code, body)
	}
	if code, body = get(console, "GET", "/v1/holds/"+holds[0].ID); code != 200 || !strings.Contains(body, `"format":"possessio-history-evidence/1"`) {
		t.Fatalf("hold %d %s", code, body)
	}
	if code, body = get(console, "GET", "/v1/verify"); code != 200 || !strings.Contains(body, `"broken_at":0`) {
		t.Fatalf("verify %d %s", code, body)
	}
	if code, _ = get(console, "POST", "/v1/timeline?subject="+subj); code != 405 {
		t.Fatalf("POST %d", code)
	}
	if code, _ = get(console, "GET", "/v1/timeline?subject=dev-a"); code != 400 {
		t.Fatalf("valor cru no lugar do pseudônimo: %d", code)
	}
	if code, _ = get(console, "GET", "/v1/holds/..%2fx"); code != 404 {
		t.Fatalf("caminho codificado: %d", code)
	}
	if code, _ = get(client("intruso"), "GET", "/v1/subjects"); code != 403 {
		t.Fatalf("nome não permitido: %d", code)
	}
	if code, _ = get(client(""), "GET", "/v1/subjects"); code != 0 {
		t.Fatalf("sem certificado: %d", code)
	}
	if err := r.store.Close(); err != nil {
		t.Fatal(err)
	}
	segs, _ := filepath.Glob(filepath.Join(r.dir, "h", "access", "history-access-*.log"))
	var all string
	for _, s := range segs {
		b, _ := os.ReadFile(filepath.Clean(s))
		all += string(b)
	}
	if n := strings.Count(all, `"type":"history.access"`); n != 9 {
		t.Fatalf("%d acessos na trilha, esperado 9 (todo acesso com certificado válido):\n%s", n, all)
	}
	if !strings.Contains(all, `"client":"intruso"`) || !strings.Contains(all, `"status":403`) || !strings.Contains(all, `"status":405`) {
		t.Fatal("recusas fora da trilha de acesso")
	}
}
