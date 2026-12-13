// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Confere que um keys.Signer (arquivo, AWS KMS ou Vault Transit; PKCS#11 recusado por exigir cgo), exposto como
// crypto.Signer por keys.CryptoSigner, assina a CRL publicada. Roda sempre; a tag possessio_keys da branch
// feat/go-pki-enroll deixou de ser necessária depois do merge com a feat/hardening, que trouxe go/keys.

package pki_test

import (
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"possessiosec.com/possessio/go/keys"
	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
)

func TestCRLIsSignedThroughGoKeys(t *testing.T) {
	s, err := keys.Open("generate", keys.Options{Lab: true})
	if err != nil {
		t.Fatal(err)
	}
	cert := pkitest.Cert().CN("Example Device CA KMS").Key(s.Public()).Issuer(hier.Root).
		Validity(now.Add(-24*time.Hour), now.Add(365*24*time.Hour)).CA(0).
		KeyUsage(true, pkitest.DigitalSignature, pkitest.KeyCertSign, pkitest.CRLSign).Build()
	b, err := pki.BuildCRL(pki.CryptoCaSigner{Cert: cert, Key: keys.CryptoSigner(s, 5*time.Second), Alg: pki.ECDSASHA256}, big.NewInt(1), now, now.Add(day), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Open("pkcs11:module=/x", keys.Options{}); !errors.Is(err, keys.ErrUnsupported) {
		t.Error("PKCS#11 tem de ser recusado sem cgo")
	}
	crl, err := x509.ParseRevocationList(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("CRL assinada pelo go/keys não confere com o certificado da CA: %v", err)
	}
}
