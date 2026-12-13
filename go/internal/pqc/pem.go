// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pqc

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// PEM block types of the composite key in the RFC 10073 §4 raw serialization
// (private: mldsaSeed || ed25519Seed; public: mldsaPK || ed25519PK). The
// PKCS#8 / SPKI wrappers of RFC 10073 §5 are not used because the standard
// library does not parse them yet; the raw bytes are the same.
const (
	PEMPrivate = "MLDSA65-ED25519 PRIVATE KEY"
	PEMPublic  = "MLDSA65-ED25519 PUBLIC KEY"
)

// ErrPEM is a PEM input that is neither a composite key nor, where allowed, a
// legacy Ed25519 key.
var ErrPEM = errors.New("pqc: PEM is not a composite (or Ed25519) key")

// MarshalPrivatePEM encodes k.
func MarshalPrivatePEM(k *PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: PEMPrivate, Bytes: k.Bytes()})
}

// MarshalPublicPEM encodes p.
func MarshalPublicPEM(p *PublicKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: PEMPublic, Bytes: p.Bytes()})
}

// ParsePrivatePEM decodes a composite private key.
func ParsePrivatePEM(b []byte) (*PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != PEMPrivate {
		return nil, ErrPEM
	}
	return NewPrivateKey(blk.Bytes)
}

// ParsePublicPEM decodes a verification key: a composite public key, or a
// legacy Ed25519 SPKI ("PUBLIC KEY") as ClassicKey for the transition.
func ParsePublicPEM(b []byte) (Key, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, ErrPEM
	}
	switch blk.Type {
	case PEMPublic:
		return NewPublicKey(blk.Bytes)
	case "PUBLIC KEY":
		p, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if ek, ok := p.(ed25519.PublicKey); err == nil && ok {
			return ClassicKey(ek), nil
		}
	}
	return nil, ErrPEM
}
