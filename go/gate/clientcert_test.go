// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Certificado do aparelho no caminho do gate (BK-EX10..EX16): a política entra antes do x5t.

var devNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

type devCert struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

func devIssue(t *testing.T, name string, key crypto.Signer, parent *devCert, ca bool, extra ...func(*x509.Certificate)) *devCert {
	t.Helper()
	serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: devNow.Add(-time.Hour), NotAfter: devNow.Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: ca}
	if ca {
		tpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		tpl.URIs = []*url.URL{{Scheme: "urn", Opaque: "possessio:device:" + name}}
	}
	for _, f := range extra {
		f(tpl)
	}
	pc, pk := tpl, key
	if parent != nil {
		pc, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, pc, key.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &devCert{cert: c, der: der, key: key}
}

func ec(t *testing.T) crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pemText(cs ...*devCert) string {
	var b strings.Builder
	for _, c := range cs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der}))
	}
	return b.String()
}

// xfccOf monta o XFCC como o Envoy (SANITIZE_SET, cert: true): Hash e Cert percent-encoded.
func xfccOf(leaf *devCert, chain ...*devCert) string {
	h := sha256Hex(leaf.der)
	v := "By=spiffe://example.org/possessio/gate;Hash=" + h + `;Cert="` + url.QueryEscape(pemText(leaf)) + `"`
	if len(chain) > 0 {
		v += `;Chain="` + url.QueryEscape(pemText(append([]*devCert{leaf}, chain...)...)) + `"`
	}
	return v
}

func sha256Hex(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

func certEval(xfcc string) *eval {
	// cfg vazio: a configuração por requisição do gate (sem xfccBy nem certificateHeader)
	return &eval{cfg: &Config{CertificateSource: CertSourceXFCC}, req: &CheckRequest{EdgeCaller: true, Headers: map[string][]string{xfccHeader: {xfcc}}}}
}

func TestGateClientCertificatePolicy(t *testing.T) {
	root := devIssue(t, "root", ec(t), nil, true)
	inter := devIssue(t, "inter", ec(t), root, true)
	foreignRoot := devIssue(t, "foreign-root", ec(t), nil, true)
	pol, err := server.NewClientCertPolicy([]byte(pemText(root, inter)), server.DefaultCertLimits, func() time.Time { return devNow })
	if err != nil {
		t.Fatal(err)
	}
	onlyRoot, _ := server.NewClientCertPolicy([]byte(pemText(root)), server.DefaultCertLimits, func() time.Time { return devNow })
	rsa1024 := weakRSA1024(t)
	good := devIssue(t, "good", ec(t), inter, false)

	g := &Gate{}
	g.SetClientCertPolicy(pol)
	gRootOnly := &Gate{}
	gRootOnly.SetClientCertPolicy(onlyRoot)
	lab := &Gate{} // sem CA de aparelhos: só a forma

	huge := strings.Repeat("a", server.MaxXfccBytes+1)
	bigCert := `Hash=` + sha256Hex(good.der) + `;Cert="` + strings.Repeat("A", server.MaxCertB64+1) + `"`
	cases := []struct {
		name   string
		g      *Gate
		xfcc   string
		reason string
	}{
		{"folha da CA de aparelhos", g, xfccOf(good), ""},
		{"intermediária pelo Chain do XFCC", gRootOnly, xfccOf(good, inter), ""},
		{"intermediária ausente com só a raiz", gRootOnly, xfccOf(good), "cert.UNTRUSTED"},
		{"outra CA", g, xfccOf(devIssue(t, "foreign", ec(t), foreignRoot, false)), "cert.UNTRUSTED"},
		{"RSA 1024", g, xfccOf(devIssue(t, "weak", rsa1024, inter, false)), "cert.ALGORITHM"},
		{"RSA 1024 sem CA (laboratório)", lab, xfccOf(devIssue(t, "weak2", rsa1024, inter, false)), "cert.ALGORITHM"},
		{"folha boa sem CA (laboratório)", lab, xfccOf(good), ""},
		{"XFCC acima de 32 KiB", g, huge, "cert.TOO_LARGE"},
		{"Cert acima de 6 KiB antes do base64", g, bigCert, "cert.TOO_LARGE"},
		{"só Hash com CA configurada", g, "Hash=" + sha256Hex(good.der), "cert.UNVERIFIED"},
		{"só Hash sem CA (laboratório)", lab, "Hash=" + sha256Hex(good.der), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := certEval(c.xfcc)
			c.g.certificate(e)
			if e.failure != c.reason {
				t.Fatalf("motivo %q, esperado %q", e.failure, c.reason)
			}
			if c.reason == "" && (e.x5t == nil || *e.x5t != server.X5tS256(good.der)) {
				t.Fatalf("x5t %v", e.x5t)
			}
			if c.reason != "" && e.x5t != nil {
				t.Fatal("x5t preenchido numa recusa")
			}
		})
	}
}

// O cabeçalho de certificado da borda (edge.certificateHeader) passa pela mesma política do XFCC (BK-EX10..EX16),
// tamanho antes do parse, forma e, com CA de aparelhos, a cadeia.
func TestGateCertificateHeaderPolicy(t *testing.T) {
	root := devIssue(t, "root", ec(t), nil, true)
	inter := devIssue(t, "inter", ec(t), root, true)
	foreignRoot := devIssue(t, "foreign-root", ec(t), nil, true)
	pol, err := server.NewClientCertPolicy([]byte(pemText(root, inter)), server.DefaultCertLimits, func() time.Time { return devNow })
	if err != nil {
		t.Fatal(err)
	}
	rsa1024 := weakRSA1024(t)
	good := devIssue(t, "good", ec(t), inter, false)
	g := &Gate{}
	g.SetClientCertPolicy(pol)
	lab := &Gate{}
	const header = "x-client-cert"
	cases := []struct {
		name   string
		g      *Gate
		value  string
		reason string
	}{
		{"folha da CA de aparelhos", g, url.QueryEscape(pemText(good)), ""},
		{"outra CA", g, url.QueryEscape(pemText(devIssue(t, "foreign", ec(t), foreignRoot, false))), "cert.UNTRUSTED"},
		{"RSA 1024 sem CA (laboratório)", lab, url.QueryEscape(pemText(devIssue(t, "weak", rsa1024, inter, false))), "cert.ALGORITHM"},
		{"acima de 6 KiB antes do base64", g, strings.Repeat("A", server.MaxCertB64+1), "cert.TOO_LARGE"},
		{"folha boa sem CA (laboratório)", lab, url.QueryEscape(pemText(good)), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := &eval{cfg: &Config{CertificateSource: CertSourceHeader, CertificateHeader: header}, req: &CheckRequest{EdgeCaller: true,
				Headers: map[string][]string{header: {c.value}}}}
			c.g.certificate(e)
			if e.failure != c.reason {
				t.Fatalf("motivo %q, esperado %q", e.failure, c.reason)
			}
			if c.reason == "" && (e.x5t == nil || *e.x5t != server.X5tS256(good.der)) {
				t.Fatalf("x5t %v", e.x5t)
			}
			if c.reason != "" && e.x5t != nil {
				t.Fatal("x5t preenchido numa recusa")
			}
		})
	}
}

// publicOnly é a chave pública de uma fixture vestida de crypto.Signer: serve de chave do sujeito de um certificado
// assinado pela intermediária e recusa assinar. O teste da chave fraca não gera chave fraca nenhuma.
type publicOnly struct{ pub crypto.PublicKey }

func (k publicOnly) Public() crypto.PublicKey { return k.pub }

func (publicOnly) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("fixture só com chave pública: não assina")
}

// weakRSA1024 é a chave pública RSA 1024 da fixture do pacote server (go/server/testdata/rsa1024-ca.pem; só o
// certificado, a chave privada foi descartada ao gerá-la).
func weakRSA1024(t *testing.T) crypto.Signer {
	t.Helper()
	root, err := os.OpenRoot(filepath.Join("..", "server", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	raw, err := root.ReadFile("rsa1024-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" {
		t.Fatal("rsa1024-ca.pem: sem bloco CERTIFICATE")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok || k.N.BitLen() != 1024 {
		t.Fatal("rsa1024-ca.pem sem chave RSA 1024")
	}
	return publicOnly{k}
}
