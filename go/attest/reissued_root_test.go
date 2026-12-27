// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// O aparelho guarda a emissão da raiz que saiu da fábrica; o servidor fixa a emissão atual, com a mesma chave.
func TestReissuedRootInTheEvidence(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	cert := func(serial int64, name string, k *ecdsa.PrivateKey, parent *x509.Certificate, pk *ecdsa.PrivateKey, from, to time.Time) *x509.Certificate {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{SerialNumber: name}, NotBefore: from, NotAfter: to,
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		if parent == nil {
			parent = tpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, pk)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	year := func(y int) time.Time { return now.AddDate(y, 0, 0) }
	rootKey, otherKey, leafKey := key(), key(), key()
	pinnedRoot := cert(1, "raiz", rootKey, nil, rootKey, year(-4), year(16))
	factory := cert(2, "raiz", rootKey, nil, rootKey, year(-5), year(10))
	expired := cert(3, "raiz", rootKey, nil, rootKey, year(-10), year(-1))
	impostor := cert(4, "raiz", otherKey, nil, otherKey, year(-5), year(10))
	leaf := cert(5, "folha", leafKey, factory, rootKey, year(-1), year(1))
	forged := cert(6, "folha", leafKey, impostor, otherKey, year(-1), year(1))
	interKey := key()
	inter := cert(7, "intermediária", interKey, pinnedRoot, rootKey, year(-1), year(5))
	viaInter := cert(8, "folha", leafKey, inter, interKey, year(-1), year(1))
	sameKeyOtherName := cert(9, "outra raiz", rootKey, nil, rootKey, year(-5), year(10))
	notSelfIssued := cert(10, "raiz", rootKey, inter, interKey, year(-5), year(10))
	a, err := newAnchors([]*x509.Certificate{pinnedRoot})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		chain []*x509.Certificate
		at    time.Time
		ok    bool
	}{
		"raiz fixada":                               {[]*x509.Certificate{leaf, pinnedRoot}, now, true},
		"emissão de fábrica, mesma chave":           {[]*x509.Certificate{leaf, factory}, now, true},
		"emissão vencida, a âncora vale":            {[]*x509.Certificate{leaf, expired}, now, true},
		"mesmo nome, outra chave":                   {[]*x509.Certificate{forged, impostor}, now, false},
		"folha forjada com a raiz de fábrica":       {[]*x509.Certificate{forged, factory}, now, false},
		"folha boa, homônima de outra chave no fim": {[]*x509.Certificate{leaf, impostor}, now, false},
		"intermediária e emissão de fábrica":        {[]*x509.Certificate{viaInter, inter, factory}, now, true},
		"intermediária sem a raiz":                  {[]*x509.Certificate{viaInter, inter}, now, true},
		"intermediária faltando":                    {[]*x509.Certificate{viaInter, factory}, now, false},
		"mesma chave, outro nome, no fim":           {[]*x509.Certificate{leaf, sameKeyOtherName}, now, false},
		"mesmo nome e chave, emitida por outra":     {[]*x509.Certificate{leaf, notSelfIssued}, now, false},
		"folha vencida":                             {[]*x509.Certificate{leaf, factory}, year(2), false},
		"âncora vencida":                            {[]*x509.Certificate{leaf, factory}, year(17), false},
	} {
		if err := a.verify(c.chain, c.at); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
