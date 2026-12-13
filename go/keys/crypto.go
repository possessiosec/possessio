// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"context"
	"crypto"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"
)

// CryptoSigner expõe um Signer como crypto.Signer: SignDigest devolve r||s (64 bytes, ES256) e o crypto.Signer
// devolve ECDSA em DER, como pedem x509 e a PKI Go (go/pki, S-0015 §14). A chave fica no KMS, no Vault ou no
// arquivo do laboratório; o chamador nunca vê o material. Cada assinatura tem o prazo timeout.
func CryptoSigner(s Signer, timeout time.Duration) crypto.Signer {
	return cryptoSigner{s: s, timeout: timeout}
}

type cryptoSigner struct {
	s       Signer
	timeout time.Duration
}

func (c cryptoSigner) Public() crypto.PublicKey { return c.s.Public() }

func (c cryptoSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("keys: só ES256 (SHA-256)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	raw, err := c.s.SignDigest(ctx, digest)
	if err != nil {
		return nil, fmt.Errorf("assinatura remota: %w", err)
	}
	if len(raw) != 64 {
		return nil, errors.New("assinatura remota fora do formato r||s de 64 bytes")
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])})
}
