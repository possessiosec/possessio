// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pqc

import (
	"crypto/ed25519"
	"errors"
)

// Key is a verification key of a signed artifact. Its concrete type fixes the
// algorithm: a verifier never reads the algorithm from the artifact, so an
// attacker cannot ask a composite key to check a classical signature
// (BK-PQ03).
type Key interface {
	// Hybrid reports whether the key is composite (classical + ML-DSA).
	Hybrid() bool
	verify(msg []byte, ctx string, sig []byte) bool
}

// ClassicKey is a legacy Ed25519 key, accepted only while the artifact kind is
// in transition and the verifier has not yet seen a composite signature
// (Ratchet). Its signatures cover the message alone, without ctx, as before
// S-0057.
type ClassicKey ed25519.PublicKey

// Hybrid is false.
func (ClassicKey) Hybrid() bool { return false }

func (k ClassicKey) verify(msg []byte, _ string, sig []byte) bool {
	return len(k) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(ed25519.PublicKey(k), msg, sig)
}

// Hybrid is true.
func (p *PublicKey) Hybrid() bool { return true }

func (p *PublicKey) verify(msg []byte, ctx string, sig []byte) bool { return Verify(p, msg, ctx, sig) }

// VerifyKey checks sig with whatever algorithm k's type fixes.
func VerifyKey(k Key, msg []byte, ctx string, sig []byte) bool {
	return k != nil && k.verify(msg, ctx, sig)
}

// ParseKey decodes a raw public key by its exact length: 32 bytes is a legacy
// Ed25519 key, PublicKeySize bytes is a composite key; anything else fails.
func ParseKey(b []byte) (Key, error) {
	switch len(b) {
	case ed25519.PublicKeySize:
		return ClassicKey(append([]byte(nil), b...)), nil
	case PublicKeySize:
		return NewPublicKey(b)
	}
	return nil, ErrKey
}

// ErrDowngradeSignature is the refusal of a classical signature by a Ratchet.
var ErrDowngradeSignature = errors.New("pqc: classical signature after hybrid (downgrade)")

// Ratchet is the per-stream anti-downgrade state (BK-PQ04): once a composite
// signature verified, or when RequireHybrid is set by the operator, classical
// keys are refused for the rest of the stream. It only moves one way.
type Ratchet struct {
	RequireHybrid bool
	seen          bool
}

// Allow reports whether a signature by k may be checked at all.
func (r *Ratchet) Allow(k Key) bool {
	return k != nil && (k.Hybrid() || !(r.RequireHybrid || r.seen))
}

// Verified records a signature by k that verified.
func (r *Ratchet) Verified(k Key) {
	if k != nil && k.Hybrid() {
		r.seen = true
	}
}

// Hybrid reports whether the stream is past the point of no return.
func (r *Ratchet) Hybrid() bool { return r.RequireHybrid || r.seen }

// Signer produces signatures that the matching Key verifies: a composite key,
// or a legacy Ed25519 key kept only to read old configurations.
type Signer interface {
	Sign(msg []byte, ctx string) ([]byte, error)
	Key() Key
}

// Key returns the composite verification key (Signer).
func (k *PrivateKey) Key() Key { return k.pub }

// ClassicSigner is a legacy Ed25519 signing key; ctx is ignored, as in the
// signatures made before S-0057.
type ClassicSigner ed25519.PrivateKey

// Sign signs msg with Ed25519.
func (s ClassicSigner) Sign(msg []byte, _ string) ([]byte, error) {
	if len(s) != ed25519.PrivateKeySize {
		return nil, ErrKey
	}
	return ed25519.Sign(ed25519.PrivateKey(s), msg), nil
}

// Key returns the Ed25519 public key.
func (s ClassicSigner) Key() Key {
	return ClassicKey(ed25519.PrivateKey(s).Public().(ed25519.PublicKey))
}
