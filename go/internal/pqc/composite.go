// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package pqc holds the hybrid post-quantum primitives of the suite (S-0057):
// the composite ML-DSA-65 + Ed25519 signature of RFC 10073
// (id-MLDSA65-Ed25519-SHA512) and the TLS policies that pin the hybrid key
// exchange. A composite signature is valid only when both components verify,
// so it stays unforgeable while either ML-DSA or Ed25519 stands (BK-PQ02).
//
// The algorithm is bound to the key, never read from the message: a verifier
// holding a composite key has no path that accepts a classical-only
// signature (BK-PQ03).
package pqc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
)

// Algorithm identifiers of RFC 10073 §6 for the one composite the suite uses.
const (
	Name  = "MLDSA65-Ed25519-SHA512"
	OID   = "1.3.6.1.5.5.7.6.48"
	label = "COMPSIG-MLDSA65-Ed25519-SHA512"
	// prefix is the RFC 10073 §3 domain separator, 32 ASCII bytes.
	prefix = "CompositeAlgorithmSignatures2025"
)

// Sizes of the serialized forms (RFC 10073 §4: no length prefixes, ML-DSA
// component first).
const (
	mldsaPub       = 1952
	mldsaSig       = 3309
	seedSize       = 32
	PublicKeySize  = mldsaPub + ed25519.PublicKeySize // 1984
	PrivateKeySize = seedSize + ed25519.SeedSize      // 64
	SignatureSize  = mldsaSig + ed25519.SignatureSize // 3373
	MaxContext     = 255
)

// Errors.
var (
	ErrKey       = errors.New("pqc: malformed composite key")
	ErrContext   = errors.New("pqc: context longer than 255 bytes")
	ErrSignature = errors.New("pqc: invalid composite signature")
)

// PublicKey is a composite verification key.
type PublicKey struct {
	ml *mldsa.PublicKey
	ed ed25519.PublicKey
}

// PrivateKey is a composite signing key.
type PrivateKey struct {
	ml  *mldsa.PrivateKey
	ed  ed25519.PrivateKey
	pub *PublicKey
}

// GenerateKey makes a fresh composite key from crypto/rand.
func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return NewPrivateKey(seed)
}

// NewPrivateKey decodes mldsaSeed || ed25519Seed (64 bytes).
func NewPrivateKey(b []byte) (*PrivateKey, error) {
	if len(b) != PrivateKeySize {
		return nil, ErrKey
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b[:seedSize])
	if err != nil {
		return nil, ErrKey
	}
	ed := ed25519.NewKeyFromSeed(b[seedSize:])
	pub := &PublicKey{ml: ml.PublicKey(), ed: ed.Public().(ed25519.PublicKey)}
	return &PrivateKey{ml: ml, ed: ed, pub: pub}, nil
}

// Bytes returns mldsaSeed || ed25519Seed.
func (k *PrivateKey) Bytes() []byte {
	return append(k.ml.Bytes(), k.ed.Seed()...)
}

// Public returns the composite verification key.
func (k *PrivateKey) Public() *PublicKey { return k.pub }

// NewPublicKey decodes mldsaPK || ed25519PK (1984 bytes).
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, ErrKey
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b[:mldsaPub])
	if err != nil {
		return nil, ErrKey
	}
	return &PublicKey{ml: ml, ed: ed25519.PublicKey(bytes.Clone(b[mldsaPub:]))}, nil
}

// Bytes returns mldsaPK || ed25519PK.
func (p *PublicKey) Bytes() []byte { return append(p.ml.Bytes(), p.ed...) }

// Equal reports whether both components match.
func (p *PublicKey) Equal(q *PublicKey) bool {
	return q != nil && p.ml.Equal(q.ml) && p.ed.Equal(q.ed)
}

// representative builds M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
// (RFC 10073 §3.2 step 2).
func representative(msg []byte, ctx string) ([]byte, error) {
	n := len(ctx)
	if n < 0 || n > MaxContext {
		return nil, ErrContext
	}
	ph := sha512.Sum512(msg)
	m := make([]byte, 0, len(prefix)+len(label)+1+len(ctx)+len(ph))
	m = append(m, prefix...)
	m = append(m, label...)
	m = append(m, uint8(n)) // 0..255, conferido acima
	m = append(m, ctx...)
	return append(m, ph[:]...), nil
}

// Sign signs msg under the application context ctx (domain separation; the
// suite gives each artifact kind its own ctx). Output: mldsaSig || ed25519Sig.
func (k *PrivateKey) Sign(msg []byte, ctx string) ([]byte, error) {
	m, err := representative(msg, ctx)
	if err != nil {
		return nil, err
	}
	ms, err := k.ml.Sign(nil, m, &mldsa.Options{Context: label})
	if err != nil {
		return nil, err
	}
	if len(ms) != mldsaSig {
		return nil, ErrSignature
	}
	return append(ms, ed25519.Sign(k.ed, m)...), nil
}

// Verify reports whether sig is a composite signature of msg under ctx. Both
// components must verify (RFC 10073 §3.3); there is no partial success.
func Verify(p *PublicKey, msg []byte, ctx string, sig []byte) bool {
	if p == nil || len(sig) != SignatureSize {
		return false
	}
	m, err := representative(msg, ctx)
	if err != nil {
		return false
	}
	okML := mldsa.Verify(p.ml, m, sig[:mldsaSig], &mldsa.Options{Context: label}) == nil
	okEd := ed25519.Verify(p.ed, m, sig[mldsaSig:])
	return okML && okEd
}
