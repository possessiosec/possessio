// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sort"
	"testing"
)

// ---- a software authenticator, enough to exercise every check ----

func enc(v interface{}) []byte {
	var b bytes.Buffer
	encTo(&b, v)
	return b.Bytes()
}

// u16 is n as two big-endian bytes, for lengths the tests know are small.
func u16(n int) []byte {
	if n < 0 || n > 0xffff {
		panic("u16")
	}
	var w [8]byte
	binary.BigEndian.PutUint64(w[:], uint64(n&0xffff))
	return w[6:8]
}

func head(b *bytes.Buffer, major byte, n uint64) {
	switch {
	case n < 24:
		b.WriteByte(major<<5 | byte(n))
	case n < 256:
		b.WriteByte(major<<5 | 24)
		b.WriteByte(byte(n))
	case n < 65536:
		b.WriteByte(major<<5 | 25)
		_ = binary.Write(b, binary.BigEndian, uint16(n))
	default:
		b.WriteByte(major<<5 | 26)
		var w [8]byte
		binary.BigEndian.PutUint64(w[:], n)
		b.Write(w[4:8])
	}
}

type kv struct {
	k, v interface{}
}

func encTo(b *bytes.Buffer, v interface{}) {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			head(b, 0, uint64(x))
		} else {
			head(b, 1, uint64(-1-x))
		}
	case []byte:
		head(b, 2, uint64(len(x)))
		b.Write(x)
	case string:
		head(b, 3, uint64(len(x)))
		b.WriteString(x)
	case []kv:
		head(b, 5, uint64(len(x)))
		for _, p := range x {
			encTo(b, p.k)
			encTo(b, p.v)
		}
	case map[string]interface{}:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		head(b, 5, uint64(len(keys)))
		for _, k := range keys {
			encTo(b, k)
			encTo(b, x[k])
		}
	default:
		panic("enc")
	}
}

type authn struct {
	t      *testing.T
	rpID   string
	origin string
	id     []byte
	ec     *ecdsa.PrivateKey
	ed     ed25519.PrivateKey
	count  uint32
	flags  byte
}

func newES256(t *testing.T) *authn {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &authn{t: t, rpID: "localhost", origin: "http://localhost:9440", id: []byte("cred-es256-0001"), ec: k, flags: flagUP | flagUV}
}

func newEd25519(t *testing.T) *authn {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return &authn{t: t, rpID: "localhost", origin: "http://localhost:9440", id: []byte("cred-ed-0001"), ed: k, flags: flagUP | flagUV}
}

func (a *authn) cose() []byte {
	if a.ed != nil {
		return enc([]kv{{1, 1}, {3, -8}, {-1, 6}, {-2, []byte(a.ed.Public().(ed25519.PublicKey))}})
	}
	pt, err := a.ec.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	x, y := pt[1:33], pt[33:65]
	return enc([]kv{{1, 2}, {3, -7}, {-1, 1}, {-2, x}, {-3, y}})
}

func (a *authn) clientData(typ string, challenge []byte) []byte {
	b, _ := json.Marshal(map[string]interface{}{"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": a.origin, "crossOrigin": false})
	return b
}

func (a *authn) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(a.rpID))
	var b bytes.Buffer
	b.Write(h[:])
	f := a.flags
	if attested {
		f |= flagAT
	}
	b.WriteByte(f)
	_ = binary.Write(&b, binary.BigEndian, a.count)
	if attested {
		b.Write(make([]byte, 16))
		b.Write(u16(len(a.id)))
		b.Write(a.id)
		b.Write(a.cose())
	}
	return b.Bytes()
}

func (a *authn) create(challenge []byte) (cdj, att []byte) {
	cdj = a.clientData("webauthn.create", challenge)
	att = enc(map[string]interface{}{"fmt": "none", "attStmt": map[string]interface{}{}, "authData": a.authData(true)})
	return
}

func (a *authn) get(challenge []byte) (cdj, ad, sig []byte) {
	cdj = a.clientData("webauthn.get", challenge)
	ad = a.authData(false)
	h := sha256.Sum256(cdj)
	msg := append(append([]byte(nil), ad...), h[:]...)
	if a.ed != nil {
		sig = ed25519.Sign(a.ed, msg)
	} else {
		d := sha256.Sum256(msg)
		sig, _ = ecdsa.SignASN1(rand.Reader, a.ec, d[:])
	}
	return
}

var rp = RP{ID: "localhost", Origin: "http://localhost:9440"}

func reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func register(t *testing.T, a *authn) Credential {
	t.Helper()
	ch := []byte("challenge-registration-000000001")
	cdj, att := a.create(ch)
	c, err := rp.VerifyRegistration(ch, cdj, att, a.id)
	if err != nil {
		t.Fatalf("registration: %v", err)
	}
	return c
}

// ---- registration ----

func TestRegistrationAndAssertionBothAlgorithms(t *testing.T) {
	for _, a := range []*authn{newES256(t), newEd25519(t)} {
		c := register(t, a)
		if !bytes.Equal(c.ID, a.id) {
			t.Fatalf("id %q", c.ID)
		}
		for i := 0; i < 3; i++ {
			a.count++
			ch := []byte("challenge-login-0000000000000000")
			cdj, ad, sig := a.get(ch)
			n, err := rp.VerifyAssertion(ch, c, cdj, ad, sig)
			if err != nil {
				t.Fatalf("assertion %d: %v", i, err)
			}
			c.SignCount = n
		}
	}
}

func TestRegistrationRefusals(t *testing.T) {
	ch := []byte("challenge-registration-000000001")
	cases := []struct {
		name, want string
		mut        func(a *authn, cdj, att, id *[]byte)
	}{
		{"other challenge", ReasonChallenge, func(a *authn, cdj, att, id *[]byte) { *cdj = a.clientData("webauthn.create", []byte("other")) }},
		{"get used to create", ReasonType, func(a *authn, cdj, att, id *[]byte) { *cdj = a.clientData("webauthn.get", ch) }},
		{"other origin", ReasonOrigin, func(a *authn, cdj, att, id *[]byte) {
			a.origin = "http://evil.localhost:9440"
			*cdj = a.clientData("webauthn.create", ch)
		}},
		{"other rp", ReasonRPID, func(a *authn, cdj, att, id *[]byte) {
			a.rpID = "evil.example"
			_, *att = a.create(ch)
		}},
		{"no user verification", ReasonFlags, func(a *authn, cdj, att, id *[]byte) {
			a.flags = flagUP
			_, *att = a.create(ch)
		}},
		{"raw id differs", ReasonIDMismatch, func(a *authn, cdj, att, id *[]byte) { *id = []byte("someone-else") }},
		{"garbage attestation", ReasonMalformed, func(a *authn, cdj, att, id *[]byte) { *att = []byte{0xbf, 0x01} }},
		{"trailing bytes after key", ReasonMalformed, func(a *authn, cdj, att, id *[]byte) {
			ad := append(a.authData(true), 0x00)
			*att = enc(map[string]interface{}{"fmt": "none", "attStmt": map[string]interface{}{}, "authData": ad})
		}},
	}
	for _, c := range cases {
		a := newES256(t)
		cdj, att := a.create(ch)
		id := a.id
		c.mut(a, &cdj, &att, &id)
		_, err := rp.VerifyRegistration(ch, cdj, att, id)
		if reason(err) != c.want {
			t.Errorf("%s: got %v, want %s", c.name, err, c.want)
		}
	}
}

func TestUnsupportedKeyRefused(t *testing.T) {
	a := newES256(t)
	ch := []byte("challenge-registration-000000001")
	// RS256 (alg -257): this console accepts only ES256 and EdDSA.
	key := enc([]kv{{1, 3}, {3, -257}, {-1, []byte{1}}, {-2, []byte{1, 0, 1}}})
	h := sha256.Sum256([]byte(a.rpID))
	var ad bytes.Buffer
	ad.Write(h[:])
	ad.WriteByte(flagUP | flagUV | flagAT)
	ad.Write(make([]byte, 4+16))
	ad.Write(u16(len(a.id)))
	ad.Write(a.id)
	ad.Write(key)
	att := enc(map[string]interface{}{"fmt": "none", "attStmt": map[string]interface{}{}, "authData": ad.Bytes()})
	if _, err := rp.VerifyRegistration(ch, a.clientData("webauthn.create", ch), att, a.id); reason(err) != ReasonKey {
		t.Fatalf("got %v", err)
	}
	// An ES256 point off the curve.
	bad := enc([]kv{{1, 2}, {3, -7}, {-1, 1}, {-2, bytes.Repeat([]byte{1}, 32)}, {-3, bytes.Repeat([]byte{2}, 32)}})
	raw := ad.Bytes()
	raw = append(raw[:len(raw)-len(key)], bad...)
	att = enc(map[string]interface{}{"fmt": "none", "attStmt": map[string]interface{}{}, "authData": raw})
	if _, err := rp.VerifyRegistration(ch, a.clientData("webauthn.create", ch), att, a.id); reason(err) != ReasonKey {
		t.Fatalf("off curve: %v", err)
	}
}

// ---- assertion ----

func TestAssertionRefusals(t *testing.T) {
	ch := []byte("challenge-login-0000000000000000")
	cases := []struct {
		name, want string
		mut        func(a *authn, cdj, ad, sig *[]byte)
	}{
		{"tampered signature", ReasonSignature, func(a *authn, cdj, ad, sig *[]byte) { (*sig)[len(*sig)-1] ^= 1 }},
		{"tampered client data", ReasonSignature, func(a *authn, cdj, ad, sig *[]byte) {
			*cdj = bytes.Replace(*cdj, []byte(`"crossOrigin":false`), []byte(`"crossOrigin":false `), 1)
		}},
		{"replayed challenge", ReasonChallenge, func(a *authn, cdj, ad, sig *[]byte) { *cdj, *ad, *sig = a.get([]byte("old")) }},
		{"create used to get", ReasonType, func(a *authn, cdj, ad, sig *[]byte) { *cdj = a.clientData("webauthn.create", ch) }},
		{"cross origin", ReasonOrigin, func(a *authn, cdj, ad, sig *[]byte) {
			b, _ := json.Marshal(map[string]interface{}{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(ch), "origin": a.origin, "crossOrigin": true})
			*cdj = b
		}},
		{"user not verified", ReasonFlags, func(a *authn, cdj, ad, sig *[]byte) {
			a.flags = flagUP
			*cdj, *ad, *sig = a.get(ch)
		}},
		{"counter went back (cloned key)", ReasonCounter, func(a *authn, cdj, ad, sig *[]byte) {
			a.count = 3
			*cdj, *ad, *sig = a.get(ch)
		}},
		{"short authenticator data", ReasonMalformed, func(a *authn, cdj, ad, sig *[]byte) { *ad = (*ad)[:20] }},
	}
	for _, c := range cases {
		for _, a := range []*authn{newES256(t), newEd25519(t)} {
			cred := register(t, a)
			cred.SignCount = 5
			a.count = 6
			cdj, ad, sig := a.get(ch)
			c.mut(a, &cdj, &ad, &sig)
			if _, err := rp.VerifyAssertion(ch, cred, cdj, ad, sig); reason(err) != c.want {
				t.Errorf("%s: got %v, want %s", c.name, err, c.want)
			}
		}
	}
}

// Authenticators without a counter (passkeys synced by iCloud or Google keep
// it at zero) stay accepted while both sides are zero.
func TestZeroCounterAccepted(t *testing.T) {
	a := newES256(t)
	cred := register(t, a)
	ch := []byte("challenge-login-0000000000000000")
	for i := 0; i < 2; i++ {
		cdj, ad, sig := a.get(ch)
		if _, err := rp.VerifyAssertion(ch, cred, cdj, ad, sig); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCBORRefusesWhatItDoesNotKnow(t *testing.T) {
	for name, b := range map[string][]byte{
		"indefinite map": {0xbf, 0xff},
		"tag":            {0xc0, 0x01},
		"float":          {0xfa, 0, 0, 0, 0},
		"truncated":      {0x58, 0x10, 0x01},
		"duplicate key":  {0xa2, 0x01, 0x01, 0x01, 0x02},
		"deep":           append(bytes.Repeat([]byte{0x81}, 20), 0x01),
	} {
		if _, _, err := decodeOne(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
