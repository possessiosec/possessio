// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package softauthn is a software ES256 authenticator for the console's
// tests: it answers navigator.credentials.create() and get() the way a
// passkey does, with presence and user verification. Never used outside tests.
package softauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
)

// Authenticator holds one credential.
type Authenticator struct {
	RPID   string
	Origin string
	ID     []byte
	Key    *ecdsa.PrivateKey
	Count  uint32
}

// New returns an authenticator for rpID and origin.
func New(rpID, origin string) *Authenticator {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &Authenticator{RPID: rpID, Origin: origin, ID: id, Key: k}
}

var b64 = base64.RawURLEncoding

// head writes a CBOR head; lengths here are small and known (tests only).
func head(b *bytes.Buffer, major byte, n int) {
	switch {
	case n < 0 || n > 0xffff:
		panic("softauthn: length")
	case n < 24:
		b.WriteByte(major<<5 | lowByte(n))
	case n < 256:
		b.WriteByte(major<<5 | 24)
		b.WriteByte(lowByte(n))
	default:
		b.WriteByte(major<<5 | 25)
		b.Write(u16(n))
	}
}

// lowByte is the low byte of n, without a narrowing conversion.
func lowByte(n int) byte {
	var w [8]byte
	binary.BigEndian.PutUint64(w[:], uint64(n&0xff)) // n&0xff cabe em um byte
	return w[7]
}

func u16(n int) []byte { return []byte{lowByte(n >> 8), lowByte(n)} }

func text(b *bytes.Buffer, s string) { head(b, 3, len(s)); b.WriteString(s) }
func byts(b *bytes.Buffer, p []byte) { head(b, 2, len(p)); b.Write(p) }
func sint(b *bytes.Buffer, i int) {
	if i >= 0 {
		head(b, 0, i)
	} else {
		head(b, 1, -1-i)
	}
}

func (a *Authenticator) cose() []byte {
	var b bytes.Buffer
	pt, err := a.Key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		panic(err)
	}
	x, y := pt[1:33], pt[33:65]
	head(&b, 5, 5)
	sint(&b, 1)
	sint(&b, 2)
	sint(&b, 3)
	sint(&b, -7)
	sint(&b, -1)
	sint(&b, 1)
	sint(&b, -2)
	byts(&b, x)
	sint(&b, -3)
	byts(&b, y)
	return b.Bytes()
}

func (a *Authenticator) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(a.RPID))
	var b bytes.Buffer
	b.Write(h[:])
	f := byte(0x01 | 0x04)
	if attested {
		f |= 0x40
	}
	b.WriteByte(f)
	_ = binary.Write(&b, binary.BigEndian, a.Count)
	if attested {
		b.Write(make([]byte, 16))
		b.Write(u16(len(a.ID)))
		b.Write(a.ID)
		b.Write(a.cose())
	}
	return b.Bytes()
}

func (a *Authenticator) clientData(typ, challenge string) []byte {
	j, _ := json.Marshal(map[string]interface{}{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return j
}

// Create answers creation options; challenge is base64url as the console sends it.
func (a *Authenticator) Create(challenge string) map[string]string {
	var att bytes.Buffer
	head(&att, 5, 3)
	text(&att, "fmt")
	text(&att, "none")
	text(&att, "attStmt")
	head(&att, 5, 0)
	text(&att, "authData")
	byts(&att, a.authData(true))
	return map[string]string{"id": b64.EncodeToString(a.ID), "clientDataJSON": b64.EncodeToString(a.clientData("webauthn.create", challenge)),
		"attestationObject": b64.EncodeToString(att.Bytes())}
}

// Get answers request options.
func (a *Authenticator) Get(challenge string) map[string]string {
	a.Count++
	cdj := a.clientData("webauthn.get", challenge)
	ad := a.authData(false)
	h := sha256.Sum256(cdj)
	d := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, a.Key, d[:])
	return map[string]string{"id": b64.EncodeToString(a.ID), "clientDataJSON": b64.EncodeToString(cdj),
		"authenticatorData": b64.EncodeToString(ad), "signature": b64.EncodeToString(sig)}
}
