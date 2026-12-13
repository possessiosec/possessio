// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package webauthn is the relying-party side the console needs to sign
// operators in with a passkey (S-0041), with the standard library only.
//
// Scope, on purpose: registration with attestation "none" (the operator
// enrolls their own authenticator with a single-use link; no attestation trust
// chain is checked), assertions with user presence AND user verification
// required, ES256 and EdDSA keys only, the origin and RP ID fixed by the
// operator at start-up. The checks follow WebAuthn Level 3, §7.1 and §7.2.
package webauthn

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
)

// Authenticator data flags.
const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
	flagED = 0x80
)

// COSE algorithms accepted.
const (
	AlgES256 = -7
	AlgEdDSA = -8
)

// Refusal reasons; they never carry secrets.
const (
	ReasonMalformed  = "malformed"
	ReasonType       = "type"
	ReasonChallenge  = "challenge"
	ReasonOrigin     = "origin"
	ReasonRPID       = "rp_id"
	ReasonFlags      = "flags"
	ReasonIDMismatch = "id_mismatch"
	ReasonKey        = "key"
	ReasonSignature  = "signature"
	ReasonCounter    = "counter"
)

// Error is a refusal.
type Error struct{ Reason string }

func (e *Error) Error() string { return "webauthn: " + e.Reason }

func refuse(r string) error { return &Error{Reason: r} }

// RP is the relying party: the console's RP ID and exact origin.
type RP struct {
	ID     string
	Origin string
}

// Credential is what the console stores for an operator's passkey.
type Credential struct {
	ID        []byte `json:"id"`
	Alg       int64  `json:"alg"`
	Key       []byte `json:"key"` // ES256: 0x04||X||Y; EdDSA: 32 bytes
	SignCount uint32 `json:"sign_count"`
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (rp RP) checkClientData(raw []byte, typ string, challenge []byte) error {
	var c clientData
	if len(raw) > 4096 || json.Unmarshal(raw, &c) != nil {
		return refuse(ReasonMalformed)
	}
	if c.Type != typ {
		return refuse(ReasonType)
	}
	got, err := base64.RawURLEncoding.DecodeString(c.Challenge)
	if err != nil || len(challenge) == 0 || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return refuse(ReasonChallenge)
	}
	if c.Origin != rp.Origin || c.CrossOrigin {
		return refuse(ReasonOrigin)
	}
	return nil
}

type authData struct {
	flags byte
	count uint32
	rest  []byte
}

func (rp RP) parseAuthData(b []byte) (authData, error) {
	if len(b) < 37 {
		return authData{}, refuse(ReasonMalformed)
	}
	h := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(b[:32], h[:]) != 1 {
		return authData{}, refuse(ReasonRPID)
	}
	a := authData{flags: b[32], count: binary.BigEndian.Uint32(b[33:37]), rest: b[37:]}
	if a.flags&flagUP == 0 || a.flags&flagUV == 0 {
		return authData{}, refuse(ReasonFlags)
	}
	if a.flags&flagED != 0 { // extensions are not requested, so none may come back
		return authData{}, refuse(ReasonMalformed)
	}
	return a, nil
}

// VerifyRegistration checks a navigator.credentials.create() response made for
// challenge and returns the credential to store.
func (rp RP) VerifyRegistration(challenge, clientDataJSON, attestationObject, rawID []byte) (Credential, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.create", challenge); err != nil {
		return Credential{}, err
	}
	if len(attestationObject) > 8192 {
		return Credential{}, refuse(ReasonMalformed)
	}
	v, n, err := decodeOne(attestationObject)
	m, ok := v.(map[interface{}]interface{})
	if err != nil || !ok || n != len(attestationObject) {
		return Credential{}, refuse(ReasonMalformed)
	}
	if f, _ := m["fmt"].(string); f == "" {
		return Credential{}, refuse(ReasonMalformed)
	}
	raw, ok := bytesKey(m, "authData")
	if !ok {
		return Credential{}, refuse(ReasonMalformed)
	}
	a, err := rp.parseAuthData(raw)
	if err != nil {
		return Credential{}, err
	}
	if a.flags&flagAT == 0 || len(a.rest) < 18 {
		return Credential{}, refuse(ReasonMalformed)
	}
	idLen := int(binary.BigEndian.Uint16(a.rest[16:18]))
	if idLen == 0 || idLen > 1023 || len(a.rest) < 18+idLen {
		return Credential{}, refuse(ReasonMalformed)
	}
	id := a.rest[18 : 18+idLen]
	if !bytes.Equal(id, rawID) {
		return Credential{}, refuse(ReasonIDMismatch)
	}
	keyBytes := a.rest[18+idLen:]
	kv, used, err := decodeOne(keyBytes)
	km, ok := kv.(map[interface{}]interface{})
	if err != nil || !ok || used != len(keyBytes) {
		return Credential{}, refuse(ReasonMalformed)
	}
	alg, key, err := parseCOSE(km)
	if err != nil {
		return Credential{}, err
	}
	return Credential{ID: append([]byte(nil), id...), Alg: alg, Key: key, SignCount: a.count}, nil
}

func parseCOSE(m map[interface{}]interface{}) (int64, []byte, error) {
	kty, _ := intKey(m, 1)
	alg, _ := intKey(m, 3)
	crv, _ := intKey(m, -1)
	x, _ := bytesKey(m, int64(-2))
	switch {
	case kty == 2 && alg == AlgES256 && crv == 1:
		y, _ := bytesKey(m, int64(-3))
		if len(x) != 32 || len(y) != 32 {
			return 0, nil, refuse(ReasonKey)
		}
		pt := append(append([]byte{4}, x...), y...)
		if _, err := ecdh.P256().NewPublicKey(pt); err != nil { // on the curve, not the identity
			return 0, nil, refuse(ReasonKey)
		}
		return AlgES256, pt, nil
	case kty == 1 && alg == AlgEdDSA && crv == 6:
		if len(x) != ed25519.PublicKeySize {
			return 0, nil, refuse(ReasonKey)
		}
		return AlgEdDSA, append([]byte(nil), x...), nil
	}
	return 0, nil, refuse(ReasonKey)
}

// VerifyAssertion checks a navigator.credentials.get() response made for
// challenge against cred and returns the new signature counter to store.
func (rp RP) VerifyAssertion(challenge []byte, cred Credential, clientDataJSON, authenticatorData, signature []byte) (uint32, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.get", challenge); err != nil {
		return 0, err
	}
	a, err := rp.parseAuthData(authenticatorData)
	if err != nil {
		return 0, err
	}
	if a.flags&flagAT != 0 || len(a.rest) != 0 {
		return 0, refuse(ReasonMalformed)
	}
	h := sha256.Sum256(clientDataJSON)
	msg := append(append([]byte(nil), authenticatorData...), h[:]...)
	switch cred.Alg {
	case AlgES256:
		if len(cred.Key) != 65 {
			return 0, refuse(ReasonKey)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), cred.Key)
		if err != nil {
			return 0, refuse(ReasonKey)
		}
		d := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(pub, d[:], signature) {
			return 0, refuse(ReasonSignature)
		}
	case AlgEdDSA:
		if len(cred.Key) != ed25519.PublicKeySize || !ed25519.Verify(cred.Key, msg, signature) {
			return 0, refuse(ReasonSignature)
		}
	default:
		return 0, refuse(ReasonKey)
	}
	// A counter that does not grow means a cloned authenticator (§6.1.1);
	// zero on both sides is an authenticator without a counter.
	if (a.count != 0 || cred.SignCount != 0) && a.count <= cred.SignCount {
		return 0, refuse(ReasonCounter)
	}
	return a.count, nil
}
