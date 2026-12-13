// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"testing"
)

const (
	rpID   = "app.example.com"
	origin = "https://app.example.com"
)

func cfg() Config { return Config{RPID: rpID, Origins: []string{origin}} }

// authenticator é um autenticador de software só para os testes (nunca usado fora deles).
type authenticator struct {
	alg    int
	ec     *ecdsa.PrivateKey
	ed     ed25519.PrivateKey
	rsa    *rsa.PrivateKey
	credID []byte
	aaguid [16]byte
	count  uint32
	flags  byte
}

func newAuth(t *testing.T, alg int) *authenticator {
	t.Helper()
	a := &authenticator{alg: alg, credID: bytes.Repeat([]byte{0xC1}, 16), flags: FlagUP | FlagUV}
	copy(a.aaguid[:], bytes.Repeat([]byte{0xAA}, 16))
	var err error
	switch alg {
	case AlgES256:
		a.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgEdDSA:
		_, a.ed, err = ed25519.GenerateKey(rand.Reader)
	case AlgRS256:
		a.rsa, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// CBOR mínimo para montar as estruturas do teste (independente do decodificador do pacote).
// cborHead escreve o cabeçalho na forma mais curta; os bytes vêm do big-endian de 64 bits, sem conversão que trunca.
func cborHead(major byte, n uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	switch {
	case n < 24:
		return []byte{major<<5 | b[7]}
	case n < 1<<8:
		return []byte{major<<5 | 24, b[7]}
	case n < 1<<16:
		return []byte{major<<5 | 25, b[6], b[7]}
	default:
		return []byte{major<<5 | 26, b[4], b[5], b[6], b[7]}
	}
}

// cborLen16 é o comprimento de 16 bits big-endian do authenticatorData (credentialIdLength).
func cborLen16(n int) []byte {
	if n < 0 || n > 0xffff {
		panic("comprimento fora de 16 bits")
	}
	b := binary.BigEndian.AppendUint64(nil, uint64(n))
	return b[6:]
}

func cInt(v int) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}
func cBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }
func cMap(pairs ...[]byte) []byte {
	out := cborHead(5, uint64(len(pairs)/2))
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

func (a *authenticator) coseKey() []byte {
	switch a.alg {
	case AlgES256:
		pub, err := a.ec.PublicKey.Bytes()
		if err != nil {
			panic(err)
		}
		return cMap(cInt(1), cInt(2), cInt(3), cInt(AlgES256), cInt(-1), cInt(1), cInt(-2), cBytes(pub[1:33]), cInt(-3), cBytes(pub[33:]))
	case AlgEdDSA:
		return cMap(cInt(1), cInt(1), cInt(3), cInt(AlgEdDSA), cInt(-1), cInt(6), cInt(-2), cBytes(a.ed.Public().(ed25519.PublicKey)))
	default:
		e := binary.BigEndian.AppendUint64(nil, uint64(max(a.rsa.E, 0)))
		return cMap(cInt(1), cInt(3), cInt(3), cInt(AlgRS256), cInt(-1), cBytes(a.rsa.N.Bytes()), cInt(-2), cBytes(bytes.TrimLeft(e, "\x00")))
	}
}

func (a *authenticator) authData(rp string, attested bool, flags byte) []byte {
	h := sha256.Sum256([]byte(rp))
	out := append([]byte{}, h[:]...)
	if attested {
		flags |= FlagAT
	}
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	if attested {
		out = append(out, a.aaguid[:]...)
		out = append(out, cborLen16(len(a.credID))...)
		out = append(out, a.credID...)
		out = append(out, a.coseKey()...)
	}
	return out
}

func clientData(typ string, challenge []byte, org string, extra string) []byte {
	return []byte(`{"type":"` + typ + `","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) + `","origin":"` + org + `"` + extra + `}`)
}

func (a *authenticator) attestation(authData []byte) []byte {
	return cMap(cText("fmt"), cText("none"), cText("attStmt"), cMap(), cText("authData"), cBytes(authData))
}

func (a *authenticator) sign(authData, cdj []byte) []byte {
	h := sha256.Sum256(cdj)
	msg := append(append([]byte{}, authData...), h[:]...)
	switch a.alg {
	case AlgES256:
		d := sha256.Sum256(msg)
		s, err := ecdsa.SignASN1(rand.Reader, a.ec, d[:])
		if err != nil {
			panic(err)
		}
		return s
	case AlgEdDSA:
		return ed25519.Sign(a.ed, msg)
	default:
		d := sha256.Sum256(msg)
		s, err := rsa.SignPKCS1v15(rand.Reader, a.rsa, crypto.SHA256, d[:])
		if err != nil {
			panic(err)
		}
		return s
	}
}

func register(t *testing.T, a *authenticator, challenge []byte) Credential {
	t.Helper()
	cdj := clientData("webauthn.create", challenge, origin, "")
	cred, err := cfg().VerifyRegistration(challenge, a.credID, cdj, a.attestation(a.authData(rpID, true, a.flags)))
	if err != nil {
		t.Fatalf("registro: %v", err)
	}
	return cred
}

func TestRegistrationAndAssertionAllAlgorithms(t *testing.T) {
	for _, alg := range []int{AlgES256, AlgEdDSA, AlgRS256} {
		a := newAuth(t, alg)
		ch := bytes.Repeat([]byte{7}, 32)
		cred := register(t, a, ch)
		if !bytes.Equal(cred.ID, a.credID) || cred.Alg != alg || cred.AAGUID != a.aaguid || !cred.Flags.UV {
			t.Fatalf("alg %d: credencial %+v", alg, cred)
		}
		a.count = 5
		ch2 := bytes.Repeat([]byte{9}, 32)
		ad := a.authData(rpID, false, a.flags)
		cdj := clientData("webauthn.get", ch2, origin, `,"crossOrigin":false`)
		got, err := cfg().VerifyAssertion(ch2, cred, cdj, ad, a.sign(ad, cdj))
		if err != nil {
			t.Fatalf("alg %d: asserção: %v", alg, err)
		}
		if got.SignCount != 5 || !got.Flags.UV {
			t.Fatalf("alg %d: %+v", alg, got)
		}
	}
}

func TestAssertionRefusals(t *testing.T) {
	a := newAuth(t, AlgES256)
	ch := bytes.Repeat([]byte{1}, 32)
	cred := register(t, a, ch)
	cred.SignCount = 10
	other := newAuth(t, AlgES256)

	cases := []struct {
		name string
		mut  func(ch *[]byte, cdj *[]byte, ad *[]byte, sig *[]byte)
		want error
	}{
		{"desafio diferente", func(c, _, _, _ *[]byte) { *c = bytes.Repeat([]byte{2}, 32) }, ErrChallenge},
		{"origem fora da lista", func(_, cdj, _, _ *[]byte) { *cdj = clientData("webauthn.get", ch, "https://evil.example.net", "") }, ErrOrigin},
		{"tipo create na asserção", func(_, cdj, _, _ *[]byte) { *cdj = clientData("webauthn.create", ch, origin, "") }, ErrType},
		{"crossOrigin true", func(_, cdj, _, _ *[]byte) { *cdj = clientData("webauthn.get", ch, origin, `,"crossOrigin":true`) }, ErrOrigin},
		{"membro duplicado", func(_, cdj, _, _ *[]byte) {
			*cdj = []byte(`{"type":"webauthn.get","type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"` + origin + `"}`)
		}, ErrClientData},
		{"rpId de outro site", func(_, _, ad, _ *[]byte) { a.count = 11; *ad = a.authData("evil.example.net", false, a.flags) }, ErrRPID},
		{"sem UV", func(_, _, ad, _ *[]byte) { a.count = 11; *ad = a.authData(rpID, false, FlagUP) }, ErrUserVerification},
		{"sem UP", func(_, _, ad, _ *[]byte) { a.count = 11; *ad = a.authData(rpID, false, FlagUV) }, ErrUserPresence},
		{"contador não cresce", func(_, _, ad, _ *[]byte) { a.count = 10; *ad = a.authData(rpID, false, a.flags) }, ErrCounter},
		{"assinatura de outra chave", func(_, cdj, ad, sig *[]byte) {
			a.count = 11
			*ad = a.authData(rpID, false, a.flags)
			*sig = other.sign(*ad, *cdj)
		}, ErrSignature},
		{"authData curto", func(_, _, ad, _ *[]byte) { *ad = (*ad)[:20] }, ErrAuthData},
	}
	for _, c := range cases {
		a.count = 11
		chal := ch
		cdj := clientData("webauthn.get", ch, origin, "")
		ad := a.authData(rpID, false, a.flags)
		var sig []byte
		c.mut(&chal, &cdj, &ad, &sig)
		if sig == nil {
			sig = a.sign(ad, cdj)
		}
		_, err := cfg().VerifyAssertion(chal, cred, cdj, ad, sig)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: erro %v, esperado %v", c.name, err, c.want)
		}
	}
}

func TestCounterZeroBothSidesAccepted(t *testing.T) {
	a := newAuth(t, AlgES256)
	ch := bytes.Repeat([]byte{3}, 32)
	cred := register(t, a, ch)
	ad := a.authData(rpID, false, a.flags)
	cdj := clientData("webauthn.get", ch, origin, "")
	if _, err := cfg().VerifyAssertion(ch, cred, cdj, ad, a.sign(ad, cdj)); err != nil {
		t.Fatalf("contador zero dos dois lados (passkey sincronizada) deve passar: %v", err)
	}
}

func TestRegistrationRefusals(t *testing.T) {
	a := newAuth(t, AlgES256)
	ch := bytes.Repeat([]byte{4}, 32)
	good := a.authData(rpID, true, a.flags)
	cdj := clientData("webauthn.create", ch, origin, "")
	cases := []struct {
		name string
		cdj  []byte
		att  []byte
		want error
		id   []byte
	}{
		{"tipo get", clientData("webauthn.get", ch, origin, ""), a.attestation(good), ErrType, nil},
		{"sem dados de credencial", cdj, a.attestation(a.authData(rpID, false, a.flags)), ErrAuthData, nil},
		{"sem UV", cdj, a.attestation(a.authData(rpID, true, FlagUP)), ErrUserVerification, nil},
		{"rpId errado", cdj, a.attestation(a.authData("example.org", true, a.flags)), ErrRPID, nil},
		{"CBOR com bytes sobrando", cdj, append(a.attestation(good), 0x00), ErrCBOR, nil},
		{"CBOR de tamanho indefinido", cdj, []byte{0xBF, 0xFF}, ErrCBOR, nil},
		{"chave duplicada no mapa", cdj, cMap(cText("fmt"), cText("none"), cText("fmt"), cText("none"), cText("authData"), cBytes(good)), ErrCBOR, nil},
		{"algoritmo não permitido", cdj, a.attestation(withAlg(good, a, -35)), ErrAlgorithm, nil},
		{"bytes sobrando no authData", cdj, a.attestation(append(append([]byte{}, good...), 0x01)), ErrAuthData, nil},
		{"formato de atestação desconhecido", cdj, cMap(cText("fmt"), cText("nonf"), cText("attStmt"), cMap(), cText("authData"), cBytes(good)), ErrCBOR, nil},
		{"none com attStmt não vazio", cdj, cMap(cText("fmt"), cText("none"), cText("attStmt"), cMap(cText("x"), cInt(1)), cText("authData"), cBytes(good)), ErrCBOR, nil},
		{"rawId diferente do authData", cdj, a.attestation(good), ErrCredentialID, bytes.Repeat([]byte{0xC2}, 16)},
	}
	for _, c := range cases {
		id := a.credID
		if c.id != nil {
			id = c.id
		}
		if _, err := cfg().VerifyRegistration(ch, id, c.cdj, c.att); !errors.Is(err, c.want) {
			t.Errorf("%s: erro %v, esperado %v", c.name, err, c.want)
		}
	}
}

// withAlg troca o alg da chave COSE no authData (para testar a lista de algoritmos).
func withAlg(ad []byte, a *authenticator, alg int) []byte {
	key := a.coseKey()
	i := bytes.Index(ad, key)
	pub, _ := a.ec.PublicKey.Bytes()
	nk := cMap(cInt(1), cInt(2), cInt(3), cInt(alg), cInt(-1), cInt(1), cInt(-2), cBytes(pub[1:33]), cInt(-3), cBytes(pub[33:]))
	return append(append(append([]byte{}, ad[:i]...), nk...), ad[i+len(key):]...)
}

func TestOffCurvePointRefused(t *testing.T) {
	a := newAuth(t, AlgES256)
	ch := bytes.Repeat([]byte{5}, 32)
	ad := a.authData(rpID, true, a.flags)
	pub, _ := a.ec.PublicKey.Bytes()
	bad := append([]byte{}, pub[33:]...)
	bad[31] ^= 1
	i := bytes.Index(ad, pub[33:])
	copy(ad[i:], bad)
	if _, err := cfg().VerifyRegistration(ch, a.credID, clientData("webauthn.create", ch, origin, ""), a.attestation(ad)); !errors.Is(err, ErrKey) {
		t.Fatalf("ponto fora da curva: %v", err)
	}
}

func TestFlagsBackup(t *testing.T) {
	f := parseFlags(FlagUP | FlagUV | FlagBE | FlagBS)
	if !f.UP || !f.UV || !f.BE || !f.BS {
		t.Fatalf("%+v", f)
	}
}

func TestErrorsCarryNoInput(t *testing.T) {
	_, err := cfg().VerifyRegistration([]byte("x"), nil, []byte(`{"type":"segredo-123"}`), nil)
	if err == nil || bytes.Contains([]byte(err.Error()), []byte("segredo")) {
		t.Fatalf("erro sem entrada: %v", err)
	}
}

func FuzzVerifyRegistration(f *testing.F) {
	f.Add([]byte(`{"type":"webauthn.create"}`), []byte{0xA0})
	f.Fuzz(func(t *testing.T, cdj, att []byte) {
		_, _ = cfg().VerifyRegistration([]byte("c"), nil, cdj, att)
	})
}

func FuzzCBOR(f *testing.F) {
	f.Add([]byte{0xA1, 0x01, 0x02})
	f.Fuzz(func(t *testing.T, b []byte) { _, _, _ = decodeCBOR(b, 0) })
}
