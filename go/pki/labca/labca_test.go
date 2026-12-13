// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package labca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pki"
)

// O certificado da CA de laboratório passa pelo mesmo CheckedIssuer da produção: se ela emitir fora do perfil, a
// emissão falha, e o laboratório não esconde um desvio do perfil.
func TestLabIssuerCertificatePassesTheDeviceProfile(t *testing.T) {
	now := time.Now()
	profile := pki.DefaultDeviceProfile()
	ca, err := Generate(now, 365*24*time.Hour, profile)
	if err != nil {
		t.Fatal(err)
	}
	checked := pki.NewCheckedIssuer(ca, profile, func() time.Time { return now })
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{}}, key)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := pki.NewValidity(now.UTC().Truncate(time.Second), now.Add(24*time.Hour).UTC().Truncate(time.Second))
	out, err := checked.Issue(csr, "dev_0123456789abcdef", v)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.CA())
	if _, err := out.Certificate.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if id, ok := profile.DeviceIDOf(out.Certificate); !ok || id != "dev_0123456789abcdef" {
		t.Fatalf("device_id do certificado: %q %v", id, ok)
	}
	if err := checked.Revoke(out.Certificate.SerialNumber, pki.Superseded); err != nil || !ca.Revoked(out.Certificate.SerialNumber) {
		t.Fatalf("revogação: %v", err)
	}
}
