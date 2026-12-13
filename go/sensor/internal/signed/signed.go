// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package signed is the wire format of the operators' commands shared by
// possessio-fence and possessio-heal (BK-N112, BK-N113): the exact body bytes
// in base64 and one Ed25519 signature per operator over those bytes. Each
// binary keeps its own operator keys, state and process; only this format
// is common.
package signed

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"

	"possessio/sensor/internal/strictjson"
)

// Signature is one operator's Ed25519 signature over the exact body bytes.
type Signature struct {
	Key string `json:"key"`
	Sig string `json:"sig"`
}

// Wire is a command as it travels: body bytes and signatures.
type Wire struct {
	Body string      `json:"body"`
	Sigs []Signature `json:"sigs"`
}

// Limits of one wire.
const (
	MaxWire = 64 * 1024
	MaxSigs = 8
)

// Errors of Verify.
var (
	ErrMalformed    = errors.New("malformed")
	ErrBadSignature = errors.New("bad_signature")
)

// Sign wraps body with one signature.
func Sign(body []byte, keyID string, priv ed25519.PrivateKey) ([]byte, error) {
	w := Wire{Body: base64.StdEncoding.EncodeToString(body)}
	w.Sigs = []Signature{{Key: keyID, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))}}
	return strictjson.Marshal(w)
}

// AddSignature adds one more operator's signature to a signed command.
func AddSignature(wire []byte, keyID string, priv ed25519.PrivateKey) ([]byte, error) {
	w, body, err := parse(wire)
	if err != nil {
		return nil, err
	}
	w.Sigs = append(w.Sigs, Signature{Key: keyID, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))})
	return strictjson.Marshal(w)
}

func parse(wire []byte) (Wire, []byte, error) {
	var w Wire
	if len(wire) > MaxWire {
		return w, nil, ErrMalformed
	}
	if err := strictjson.Decode(wire, &w); err != nil {
		return w, nil, ErrMalformed
	}
	body, err := base64.StdEncoding.DecodeString(w.Body)
	if err != nil || len(w.Sigs) == 0 || len(w.Sigs) > MaxSigs {
		return w, nil, ErrMalformed
	}
	return w, body, nil
}

// Verify checks every signature against the local operator keys and returns
// the body and the distinct operators that signed. Any unknown key or bad
// signature refuses the whole command.
func Verify(wire []byte, ops map[string]ed25519.PublicKey) ([]byte, []string, error) {
	w, body, err := parse(wire)
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	var signers []string
	for _, s := range w.Sigs {
		pub, ok := ops[s.Key]
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if !ok || err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, body, sig) {
			return nil, nil, ErrBadSignature
		}
		if !seen[s.Key] {
			seen[s.Key] = true
			signers = append(signers, s.Key)
		}
	}
	return body, signers, nil
}
