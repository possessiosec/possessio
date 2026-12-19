// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
)

// S-0064 (BK-CA07, ST-907): a matrícula aceita CSR P-384 com ecdsa-with-SHA384, ao lado do P-256 com ecdsa-with-SHA256.
// O hash acompanha a curva: P-384 com SHA-256, ou P-256 com SHA-384, é BAD_CSR.
func TestPkcs10P384(t *testing.T) {
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr := func(k *ecdsa.PrivateKey, alg x509.SignatureAlgorithm) []byte {
		b, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{SignatureAlgorithm: alg}, k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	r, err := ParsePkcs10(csr(k384, x509.ECDSAWithSHA384))
	if err != nil {
		t.Fatalf("P-384 com SHA-384 recusado: %v", err)
	}
	if r.PublicKey.Curve != elliptic.P384() || !r.PublicKey.Equal(&k384.PublicKey) {
		t.Fatal("chave lida não é a do CSR")
	}
	if _, err := ParsePkcs10(csr(k256, x509.ECDSAWithSHA256)); err != nil {
		t.Fatalf("P-256 com SHA-256 recusado: %v", err)
	}
	for name, b := range map[string][]byte{
		"P-384 com SHA-256": csr(k384, x509.ECDSAWithSHA256),
		"P-256 com SHA-384": csr(k256, x509.ECDSAWithSHA384),
		"P-384 com SHA-512": csr(k384, x509.ECDSAWithSHA512),
	} {
		if _, err := ParsePkcs10(b); err == nil {
			t.Errorf("%s aceito", name)
		}
	}
	// assinatura P-384 trocada: um bit
	bad := csr(k384, x509.ECDSAWithSHA384)
	bad[len(bad)-1] ^= 1
	if _, err := ParsePkcs10(bad); err == nil {
		t.Error("P-384 com assinatura corrompida aceito")
	}
}
