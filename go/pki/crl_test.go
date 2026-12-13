// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki_test

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
)

// Casos BK-A23, BK-A24, BK-A27).

var (
	now    = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	hier   = pkitest.NewHierarchy(now, 365*24*time.Hour)
	day    = 24 * time.Hour
	oidIDP = asn1.ObjectIdentifier{2, 5, 29, 28}
)

func entry(serial int64, reason pki.RevocationReason) pki.RevokedEntry {
	na := now.Add(20 * day)
	return pki.RevokedEntry{Serial: big.NewInt(serial), RevokedAt: now.Add(-600 * time.Second), Reason: reason, NotAfter: &na}
}

func buildCRL(t *testing.T, entries ...pki.RevokedEntry) *x509.RevocationList {
	t.Helper()
	b, err := pki.BuildCRL(hier.Current.Signer(), big.NewInt(7), now, now.Add(day), entries)
	if err != nil {
		t.Fatal(err)
	}
	return parseCRL(t, b)
}

func parseCRL(t *testing.T, b []byte) *x509.RevocationList {
	t.Helper()
	c, err := x509.ParseRevocationList(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCRLHasNoIssuingDistributionPointAndOnlyTheTwoAllowedExtensions(t *testing.T) { // BK-A23, BK-A27
	c := buildCRL(t, entry(10, pki.KeyCompromise))
	var oids []string
	for _, e := range c.Extensions {
		if e.Id.Equal(oidIDP) {
			t.Fatal("a CRL publicada não pode ter Issuing Distribution Point (BK-A23)")
		}
		if e.Critical {
			t.Errorf("extensão crítica %v", e.Id)
		}
		oids = append(oids, e.Id.String())
	}
	if strings.Join(oids, ",") != "2.5.29.35,2.5.29.20" {
		t.Errorf("extensões %v", oids)
	}
	if !bytes.Contains(c.RawTBSRevocationList, []byte{0x02, 0x01, 0x01}) {
		t.Error("versão v2")
	}
}

func TestCRLVerifiesWithTheIntermediateKeyAndNamesItAsIssuer(t *testing.T) { // BK-A27
	c := buildCRL(t)
	if err := c.CheckSignatureFrom(hier.Current.Certificate); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.RawIssuer, hier.Current.Certificate.RawSubject) {
		t.Error("emissor")
	}
	if c.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Error(c.SignatureAlgorithm)
	}
	if c.CheckSignatureFrom(hier.Next.Certificate) == nil {
		t.Error("a outra intermediária não pode conferir")
	}
}

func TestCRLNumberAndAuthorityKeyIdentifierMatchTheIssuer(t *testing.T) { // BK-A27
	c := buildCRL(t)
	if c.Number.Cmp(big.NewInt(7)) != 0 {
		t.Error(c.Number)
	}
	if !bytes.Equal(c.AuthorityKeyId, pkitest.KeyID(hier.Current.Certificate.PublicKey)) {
		t.Error("AKI")
	}
}

func TestEntriesCarryReasonExceptUnspecifiedAndAreSortedBySerial(t *testing.T) {
	c := buildCRL(t, entry(30, pki.Unspecified), entry(20, pki.KeyCompromise))
	if len(c.RevokedCertificateEntries) != 2 {
		t.Fatal(len(c.RevokedCertificateEntries))
	}
	first, second := c.RevokedCertificateEntries[0], c.RevokedCertificateEntries[1]
	if first.SerialNumber.Int64() != 20 || first.ReasonCode != 1 {
		t.Errorf("primeira %v %d", first.SerialNumber, first.ReasonCode)
	}
	if second.SerialNumber.Int64() != 30 || second.ReasonCode != 0 || len(second.Extensions) != 0 {
		t.Errorf("unspecified sai sem extensão de motivo")
	}
	if !second.RevocationTime.Equal(now.Add(-600 * time.Second)) {
		t.Error(second.RevocationTime)
	}
}

func TestExpiredCertificatesLeaveTheCRL(t *testing.T) { // BK-A27
	gone := now.Add(-day)
	expired := pki.RevokedEntry{Serial: big.NewInt(40), RevokedAt: now.Add(-40 * day), Reason: pki.Superseded, NotAfter: &gone}
	c := buildCRL(t, expired, entry(41, pki.Superseded))
	if len(c.RevokedCertificateEntries) != 1 || c.RevokedCertificateEntries[0].SerialNumber.Int64() != 41 {
		t.Errorf("%v", c.RevokedCertificateEntries)
	}
}

func TestEmptyCRLOmitsTheRevokedListAndStillParses(t *testing.T) {
	c := buildCRL(t)
	if len(c.RevokedCertificateEntries) != 0 || !c.NextUpdate.Equal(now.Add(day)) {
		t.Error(c.NextUpdate)
	}
}

func refused(t *testing.T, want error, signer pki.CaSigner, number int64, this, next time.Time, entries ...pki.RevokedEntry) {
	t.Helper()
	if _, err := pki.BuildCRL(signer, big.NewInt(number), this, next, entries); !errors.Is(err, want) {
		t.Errorf("esperava %v, veio %v", want, err)
	}
}

func TestWindowAbove24HoursIsRefused(t *testing.T) { // BK-A24, BK-A27
	refused(t, pki.ErrInvalidCRL, hier.Current.Signer(), 1, now, now.Add(day+time.Second))
	refused(t, pki.ErrInvalidCRL, hier.Current.Signer(), 1, now, now)
}

func TestRevocationInTheFutureAndNonPositiveNumberAreRefused(t *testing.T) {
	future := pki.RevokedEntry{Serial: big.NewInt(10), RevokedAt: now.Add(time.Second), Reason: pki.Unspecified}
	refused(t, pki.ErrInvalidCRL, hier.Current.Signer(), 7, now, now.Add(day), future)
	refused(t, pki.ErrInvalidCRL, hier.Current.Signer(), 0, now, now.Add(time.Hour))
}

func TestIssuerWithoutCRLSignIsRefused(t *testing.T) { // BK-A27
	k := pkitest.EC256()
	noCRLSign := pkitest.Ca{Certificate: pkitest.Cert().CN("No CRL Sign").Key(&k.PublicKey).Issuer(hier.Root).
		CA(0).KeyUsage(true, pkitest.KeyCertSign).Build(), Key: k}
	refused(t, pki.ErrInvalidCRL, noCRLSign.Signer(), 1, now, now.Add(time.Hour))
}

func TestSignerThatDoesNotMatchTheCertificateIsRefused(t *testing.T) { // a chave errada no HSM não publica CRL
	mixed := pkitest.Ca{Certificate: hier.Current.Certificate, Key: hier.Next.Key}
	refused(t, pki.ErrCRLSignature, mixed.Signer(), 1, now, now.Add(time.Hour))
}

func TestRevokedEntryNeedsAPositiveSerial(t *testing.T) {
	refused(t, pki.ErrInvalidCRL, hier.Current.Signer(), 1, now, now.Add(time.Hour),
		pki.RevokedEntry{Serial: big.NewInt(0), RevokedAt: now.Add(-time.Second)})
	refused(t, pki.ErrInvalidCRL, hier.Current.Signer(), 1, now, now.Add(time.Hour), pki.RevokedEntry{RevokedAt: now})
}

func TestOpenSSLReadsTheCRLWithoutIDP(t *testing.T) { // BK-A27, critério 8
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl não instalado")
	}
	b, err := pki.BuildCRL(hier.Current.Signer(), big.NewInt(7), now, now.Add(day), []pki.RevokedEntry{entry(10, pki.KeyCompromise)})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	crl, ca := filepath.Join(dir, "crl.der"), filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(crl, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, []byte(pki.EncodePEM("CERTIFICATE", hier.Current.Certificate.Raw)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "crl", "-inform", "DER", "-in", crl, "-noout", "-text", "-CAfile", ca).CombinedOutput()
	text := string(out)
	if err != nil || !strings.Contains(text, "verify OK") || !strings.Contains(text, "X509v3 CRL Number") ||
		strings.Contains(text, "Issuing Distribution Point") {
		t.Fatalf("%v\n%s", err, text)
	}
}
