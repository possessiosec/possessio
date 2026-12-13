// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"
)

// Certificados gerados no próprio teste (BK-EX10..EX19): raiz e intermediária da CA de aparelhos, folha do
// aparelho e as variações maliciosas.

var certNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

type issued struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

type certOpt func(t *x509.Certificate)

var serial int64 = 1000

func p256(tb testing.TB) crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

func issue(tb testing.TB, name string, key crypto.Signer, parent *issued, isCA bool, opts ...certOpt) *issued {
	tb.Helper()
	serial++
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             certNow.Add(-time.Hour),
		NotAfter:              certNow.Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		tpl.URIs = []*url.URL{{Scheme: "urn", Opaque: "possessio:device:" + name}}
	}
	for _, o := range opts {
		o(tpl)
	}
	parentCert, parentKey := tpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parentCert, key.Public(), parentKey)
	if err != nil {
		tb.Fatalf("%s: %v", name, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	return &issued{cert: c, der: der, key: key}
}

func pemOf(certs ...*issued) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})...)
	}
	return out
}

type pki struct {
	root, inter *issued
}

func newPKI(tb testing.TB) *pki {
	root := issue(tb, "device-root", p256(tb), nil, true)
	inter := issue(tb, "device-intermediate", p256(tb), root, true)
	return &pki{root: root, inter: inter}
}

func (p *pki) policy(tb testing.TB) *ClientCertPolicy {
	pol, err := NewClientCertPolicy(pemOf(p.root, p.inter), DefaultCertLimits, func() time.Time { return certNow })
	if err != nil {
		tb.Fatal(err)
	}
	return pol
}

func reasonOf(err error) string {
	var ce *CertError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	if err == nil {
		return ""
	}
	return "outro: " + err.Error()
}

var extCounter = 1

func extension(critical bool, size int) certOpt {
	return func(t *x509.Certificate) {
		extCounter++
		t.ExtraExtensions = append(t.ExtraExtensions, pkix.Extension{
			Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, extCounter}, Critical: critical, Value: make([]byte, size)})
	}
}

func TestClientCertPolicyTable(t *testing.T) {
	p := newPKI(t)
	pol := p.policy(t)
	other := newPKI(t)
	rsaKey := func(bits int) crypto.Signer {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	weakInter := issue(t, "weak-intermediate", rsaKey(1024), p.root, true)
	sha1Inter := issue(t, "sha1-intermediate", rsaKey(2048), p.root, true)
	sha1Leaf := issue(t, "sha1-leaf", p256(t), sha1Inter, false, func(c *x509.Certificate) { c.SignatureAlgorithm = x509.SHA1WithRSA })
	deepInter := issue(t, "deep-intermediate", p256(t), p.inter, true)

	cases := []struct {
		name   string
		leaf   []byte
		chain  [][]byte
		reason string
	}{
		{"folha P-256 da CA de aparelhos", issue(t, "ok", p256(t), p.inter, false).der, nil, ""},
		{"folha P-384", issue(t, "ok384", p384, p.inter, false).der, nil, ""},
		{"folha com a intermediária no XFCC", issue(t, "okchain", p256(t), p.inter, false).der, [][]byte{p.inter.der}, ""},
		{"outra CA", issue(t, "foreign", p256(t), other.inter, false).der, nil, "cert.UNTRUSTED"},
		{"autoassinada", issue(t, "self", p256(t), nil, false).der, nil, "cert.UNTRUSTED"},
		{"vencida", issue(t, "expired", p256(t), p.inter, false, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = certNow.Add(-48*time.Hour), certNow.Add(-time.Hour)
		}).der, nil, "cert.UNTRUSTED"},
		{"sem clientAuth", issue(t, "serverauth", p256(t), p.inter, false, func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}).der, nil, "cert.UNTRUSTED"},
		{"folha RSA 2048 (aparelho só usa EC)", issue(t, "rsa-leaf", rsaKey(2048), p.inter, false).der, nil, "cert.ALGORITHM"},
		{"folha Ed25519 (fora da spec de aparelhos)", issue(t, "ed-leaf", edKey, p.inter, false).der, nil, "cert.ALGORITHM"},
		{"curva P-224", issue(t, "p224", p224, p.inter, false).der, nil, "cert.ALGORITHM"},
		{"intermediária RSA 1024 na cadeia", issue(t, "under-weak", p256(t), weakInter, false).der, [][]byte{weakInter.der}, "cert.ALGORITHM"},
		{"assinatura SHA-1", sha1Leaf.der, [][]byte{sha1Inter.der}, "cert.ALGORITHM"},
		{"extensão crítica desconhecida", issue(t, "crit", p256(t), p.inter, false, extension(true, 4)).der, nil, "cert.UNKNOWN_CRITICAL_EXTENSION"},
		{"SANs demais", issue(t, "sans", p256(t), p.inter, false, func(c *x509.Certificate) {
			for i := 0; i < 9; i++ {
				c.DNSNames = append(c.DNSNames, "d"+strconv.Itoa(i)+".example.com")
			}
		}).der, nil, "cert.TOO_MANY_SANS"},
		{"extensões demais", issue(t, "exts", p256(t), p.inter, false, func(c *x509.Certificate) {
			for i := 0; i < 16; i++ {
				extension(false, 1)(c)
			}
		}).der, nil, "cert.TOO_MANY_EXTENSIONS"},
		{"certificado acima de 4 KiB", issue(t, "big", p256(t), p.inter, false, extension(false, 4200)).der, nil, "cert.TOO_LARGE"},
		{"cadeia profunda (3 abaixo da raiz)", issue(t, "deep", p256(t), deepInter, false).der, [][]byte{deepInter.der, p.inter.der}, "cert.CHAIN_TOO_DEEP"},
		{"cadeia acima de 16 KiB", issue(t, "fat", p256(t), p.inter, false).der,
			[][]byte{p.inter.der, make([]byte, 4096), make([]byte, 4096), make([]byte, 4096), make([]byte, 4096)}, "cert.CHAIN_TOO_LARGE"},
		{"DER lixo", []byte{0x30, 0x82, 0x01}, nil, "cert.MALFORMED"},
		{"vazio", nil, nil, "cert.MALFORMED"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := pol.Check(c.leaf, c.chain)
			if got := reasonOf(err); got != c.reason {
				t.Fatalf("motivo %q, esperado %q", got, c.reason)
			}
		})
	}
}

// Recusa ANTES de parsear: o tamanho é visto sem chamar crypto/x509 (BK-EX11).
func TestClientCertPreParseRefusesBySizeAlone(t *testing.T) {
	huge := make([]byte, DefaultCertLimits.MaxCertDER+1)
	for i := range huge {
		huge[i] = 0xff // não é DER: se o parser rodasse, o motivo seria MALFORMED
	}
	if got := reasonOf(PreParseCert(DefaultCertLimits, len(huge), nil)); got != "cert.TOO_LARGE" {
		t.Fatal(got)
	}
	pol := newPKI(t).policy(t)
	if _, err := pol.Check(huge, nil); reasonOf(err) != "cert.TOO_LARGE" {
		t.Fatal(reasonOf(err))
	}
	if got := reasonOf(PreParseCert(DefaultCertLimits, 100, []int{100, 100})); got != "cert.CHAIN_TOO_DEEP" {
		t.Fatal(got) // folha + 2 intermediárias = 3 abaixo da raiz
	}
}

// Só a CA configurada: nunca o pool do sistema, nunca pool vazio, nunca CA com algoritmo fraco (BK-EX12).
func TestClientCertPolicyRefusesBadTrustConfig(t *testing.T) {
	clock := func() time.Time { return certNow }
	if _, err := NewClientCertPolicy(nil, DefaultCertLimits, clock); err == nil {
		t.Fatal("pool vazio aceito")
	}
	if _, err := NewClientCertPolicy([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), DefaultCertLimits, clock); err == nil {
		t.Fatal("PEM inválido aceito")
	}
	weakRoot := weakRSA1024Root(t)
	if _, err := NewClientCertPolicy(pemOf(weakRoot), DefaultCertLimits, clock); err == nil {
		t.Fatal("raiz RSA 1024 aceita")
	}
	leaf := issue(t, "leaf-as-ca", p256(t), nil, false)
	if _, err := NewClientCertPolicy(pemOf(leaf), DefaultCertLimits, clock); err == nil {
		t.Fatal("certificado sem CA:TRUE aceito como âncora")
	}
	if _, err := NewClientCertPolicy(pemOf(newPKI(t).root), CertLimits{}, clock); err == nil {
		t.Fatal("limites zerados aceitos")
	}
}

// Sem CA configurada (laboratório) a forma continua limitada: tamanho, algoritmo, extensões e SANs (BK-EX13).
func TestClientCertShapeWithoutTrust(t *testing.T) {
	p := newPKI(t)
	if _, err := CheckCertShape(DefaultCertLimits, issue(t, "ok", p256(t), p.inter, false).der); err != nil {
		t.Fatal(err)
	}
	if got := reasonOf(func() error {
		_, err := CheckCertShape(DefaultCertLimits, issue(t, "rsa1024", weakRSA1024Root(t).key, p.inter, false).der)
		return err
	}()); got != "cert.ALGORITHM" {
		t.Fatal(got)
	}
}

// O x5t vem do mesmo DER que foi verificado.
func TestClientCertPolicyReturnsVerifiedLeaf(t *testing.T) {
	p := newPKI(t)
	leaf := issue(t, "ok", p256(t), p.inter, false)
	c, err := p.policy(t).Check(leaf.der, nil)
	if err != nil || X5tS256(c.Raw) != X5tS256(leaf.der) {
		t.Fatal(err)
	}
}

// XFCC grande é recusado antes de dividir e antes de decodificar o base64 (BK-EX14).
func TestXfccLimits(t *testing.T) {
	big := make([]byte, MaxXfccBytes+1)
	for i := range big {
		big[i] = 'a'
	}
	if _, err := ParseXfccLimited(string(big)); !errors.Is(err, ErrXfccTooLarge) {
		t.Fatal(err)
	}
	el := XfccElement{Cert: new(string)}
	*el.Cert = string(make([]byte, MaxCertB64+1))
	if _, _, err := el.CertificateDERLimited(DefaultCertLimits.MaxCertDER); !errors.Is(err, ErrXfccTooLarge) {
		t.Fatal(err)
	}
	ok := issue(t, "ok", p256(t), newPKI(t).inter, false)
	pemText := string(pemOf(ok))
	el.Cert = &pemText
	der, has, err := el.CertificateDERLimited(DefaultCertLimits.MaxCertDER)
	if err != nil || !has || string(der) != string(ok.der) {
		t.Fatal(err)
	}
}

// publicOnly é a chave pública de uma fixture vestida de crypto.Signer: serve de chave do sujeito de um certificado
// assinado por outra CA e recusa assinar. O teste da chave fraca não gera chave fraca nenhuma.
type publicOnly struct{ pub crypto.PublicKey }

func (k publicOnly) Public() crypto.PublicKey { return k.pub }

func (publicOnly) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("fixture só com chave pública: não assina")
}

// weakRSA1024Root lê testdata/rsa1024-ca.pem: raiz autoassinada com chave RSA 1024 (só o certificado; a chave
// privada foi descartada ao gerar a fixture). Devolve o certificado e a chave pública dele.
func weakRSA1024Root(tb testing.TB) *issued {
	tb.Helper()
	root, err := os.OpenRoot("testdata")
	if err != nil {
		tb.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			tb.Error(err)
		}
	}()
	raw, err := root.ReadFile("rsa1024-ca.pem")
	if err != nil {
		tb.Fatal(err)
	}
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" {
		tb.Fatal("rsa1024-ca.pem: sem bloco CERTIFICATE")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		tb.Fatal(err)
	}
	if k, ok := c.PublicKey.(*rsa.PublicKey); !ok || k.N.BitLen() != 1024 || !c.IsCA || c.CheckSignatureFrom(c) != nil {
		tb.Fatal("rsa1024-ca.pem não é raiz RSA 1024 autoassinada")
	}
	return &issued{cert: c, der: b.Bytes, key: publicOnly{c.PublicKey}}
}
