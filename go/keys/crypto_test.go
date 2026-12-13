// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

type failingSigner struct{ Signer }

func (failingSigner) SignDigest(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("KMS indisponível")
}

type shortSigner struct{ Signer }

func (shortSigner) SignDigest(context.Context, []byte) ([]byte, error) { return make([]byte, 63), nil }

// CryptoSigner expõe um Signer (r||s de 64 bytes, ES256) como crypto.Signer (ECDSA em DER), para a PKI Go assinar
// certificados e CRLs com a chave no KMS ou no Vault sem nunca ver o material da chave (S-0015 §14, BK-H40).
func TestCryptoSignerSignsDERVerifiableWithThePublicKey(t *testing.T) {
	s, err := Open("generate", Options{Lab: true})
	if err != nil {
		t.Fatal(err)
	}
	cs := CryptoSigner(s, time.Second)
	if pub, ok := cs.Public().(*ecdsa.PublicKey); !ok || !pub.Equal(s.Public()) {
		t.Fatal("Public não é a chave pública do Signer")
	}
	d := sha256.Sum256([]byte("tbs"))
	sig, err := cs.Sign(rand.Reader, d[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(s.Public(), d[:], sig) {
		t.Fatal("assinatura DER não confere com a chave pública")
	}
}

func TestCryptoSignerRefusesWhatGoKeysCannotSign(t *testing.T) {
	s, _ := Open("generate", Options{Lab: true})
	d := sha256.Sum256([]byte("tbs"))
	if _, err := CryptoSigner(s, time.Second).Sign(rand.Reader, d[:], crypto.SHA384); err == nil {
		t.Error("hash diferente de SHA-256 aceito")
	}
	if _, err := CryptoSigner(s, time.Second).Sign(rand.Reader, d[:20], crypto.SHA256); err == nil {
		t.Error("digest de tamanho errado aceito")
	}
	if _, err := CryptoSigner(failingSigner{s}, time.Second).Sign(rand.Reader, d[:], crypto.SHA256); err == nil {
		t.Error("falha do KMS virou assinatura")
	}
	if _, err := CryptoSigner(shortSigner{s}, time.Second).Sign(rand.Reader, d[:], crypto.SHA256); err == nil {
		t.Error("assinatura bruta fora de 64 bytes aceita")
	}
}
