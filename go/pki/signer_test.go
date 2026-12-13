// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"possessiosec.com/possessio/go/pki"
	"possessiosec.com/possessio/go/pki/pkitest"
)

// Decisão do mantenedor (S-0015 §14): a chave da intermediária e a do provisioner ficam num KMS ou HSM de rede
// atrás de um crypto.Signer genérico, com um proxy de KMS na frente de um HSM só PKCS#11; sem cgo e sem PKCS#11 em
// processo. Este teste usa um crypto.Signer opaco, que não é *ecdsa.PrivateKey e só devolve a chave pública, como
// um cliente de KMS: a PKI tem de funcionar sem nunca ver o material da chave.

// remoteSigner faz o papel de um cliente de KMS: guarda a chave longe do chamador e conta as chamadas.
type remoteSigner struct {
	key   *ecdsa.PrivateKey
	calls atomic.Int32
	fail  bool
}

func (r *remoteSigner) Public() crypto.PublicKey { return &r.key.PublicKey }

func (r *remoteSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	r.calls.Add(1)
	if r.fail {
		return nil, errors.New("KMS indisponível")
	}
	if opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("o KMS só assina digest SHA-256")
	}
	return ecdsa.SignASN1(rand.Reader, r.key, digest)
}

var _ crypto.Signer = (*remoteSigner)(nil)

func TestCRLIsSignedThroughAnOpaqueCryptoSigner(t *testing.T) {
	kms := &remoteSigner{key: hier.Current.Key}
	signer := pki.CryptoCaSigner{Cert: hier.Current.Certificate, Key: kms, Alg: pki.ECDSASHA256}
	b, err := pki.BuildCRL(signer, big.NewInt(3), now, now.Add(day), []pki.RevokedEntry{entry(10, pki.KeyCompromise)})
	if err != nil {
		t.Fatal(err)
	}
	if kms.calls.Load() != 1 {
		t.Errorf("assinou %d vezes", kms.calls.Load())
	}
	l, err := x509.ParseRevocationList(b)
	if err != nil || l.CheckSignatureFrom(hier.Current.Certificate) != nil {
		t.Fatal(err)
	}
	if f := pki.InspectCRL(b, trusted, now); len(f) != 0 {
		t.Error(f)
	}
}

func TestKMSOutageOrWrongKeyPublishesNoCRL(t *testing.T) {
	down := &remoteSigner{key: hier.Current.Key, fail: true}
	if _, err := pki.BuildCRL(pki.CryptoCaSigner{Cert: hier.Current.Certificate, Key: down, Alg: pki.ECDSASHA256},
		big.NewInt(1), now, now.Add(time.Hour), nil); !errors.Is(err, pki.ErrCRLSignature) {
		t.Error(err)
	}
	// a chave trocada no KMS não publica CRL com o nome da intermediária
	swapped := &remoteSigner{key: pkitest.EC256()}
	if _, err := pki.BuildCRL(pki.CryptoCaSigner{Cert: hier.Current.Certificate, Key: swapped, Alg: pki.ECDSASHA256},
		big.NewInt(1), now, now.Add(time.Hour), nil); !errors.Is(err, pki.ErrCRLSignature) {
		t.Error(err)
	}
}

func TestStepCATokenIsSignedThroughAnOpaqueCryptoSigner(t *testing.T) {
	f := newFake(t)
	kms := &remoteSigner{key: f.prov}
	i, err := pki.NewStepCaIssuer(f.srv.URL, "possessio-enroll", &f.prov.PublicKey, kms, profile, f.srv.Client(),
		func() time.Time { return f.clockNow })
	if err != nil {
		t.Fatal(err)
	}
	if err := i.Revoke(big.NewInt(42), pki.KeyCompromise); err != nil {
		t.Fatal(err)
	}
	if kms.calls.Load() != 1 || len(f.tokens) != 1 {
		t.Errorf("chamadas %d, tokens %d", kms.calls.Load(), len(f.tokens))
	}
}
