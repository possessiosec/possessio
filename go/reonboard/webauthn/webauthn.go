// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package webauthn é o verificador WebAuthn (Level 3, §7.1 e §7.2) do relying party que o gate hospeda no
// re-onboarding (S-0018 variante 1A, spec/suite/reonboard.md BK-O28, BK-O29). Escolha do mantenedor em
// 2026-11-29: verificador próprio e enxuto, só biblioteca padrão e jsonstrict, sem dependência externa.
//
// Aceita só o necessário: atestação ignorada (tratada como `none`, a passkey prova a pessoa e não o aparelho,
// BK-W3), algoritmos ES256, EdDSA (Ed25519) e RS256 (≥ 2048 bits), presença e verificação do usuário
// obrigatórias, origem numa lista exata e `crossOrigin` recusado. O clientDataJSON é lido pelo parser estrito
// (membro duplicado é recusado) e o CBOR por um decodificador mínimo que só aceita a forma mais curta.
// Os erros nunca trazem a entrada.
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"unicode/utf8"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Algoritmos COSE aceitos.
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

// Bits de flags do authenticatorData.
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	FlagAT = 0x40
	FlagED = 0x80
)

// Erros. A mensagem é fixa e nunca traz dado da entrada.
var (
	ErrClientData       = errors.New("webauthn: clientDataJSON inválido")
	ErrType             = errors.New("webauthn: tipo de cerimônia errado")
	ErrChallenge        = errors.New("webauthn: desafio diferente do emitido")
	ErrOrigin           = errors.New("webauthn: origem não permitida")
	ErrCBOR             = errors.New("webauthn: CBOR inválido")
	ErrAuthData         = errors.New("webauthn: authenticatorData inválido")
	ErrRPID             = errors.New("webauthn: rpIdHash diferente do RP")
	ErrUserPresence     = errors.New("webauthn: sem presença do usuário")
	ErrUserVerification = errors.New("webauthn: sem verificação do usuário")
	ErrAlgorithm        = errors.New("webauthn: algoritmo não permitido")
	ErrKey              = errors.New("webauthn: chave pública inválida")
	ErrSignature        = errors.New("webauthn: assinatura inválida")
	ErrCounter          = errors.New("webauthn: contador de assinaturas não cresceu")
	ErrConfig           = errors.New("webauthn: configuração inválida")
	ErrCredentialID     = errors.New("webauthn: id da credencial diferente do authenticatorData")
)

// Config é o relying party: RP ID (domínio registrável da aplicação) e as origens permitidas, exatas.
type Config struct {
	RPID    string
	Origins []string
	// Algs restringe os algoritmos; vazio = ES256, EdDSA e RS256.
	Algs []int
}

// Flags lidas do authenticatorData.
type Flags struct{ UP, UV, BE, BS bool }

func parseFlags(b byte) Flags {
	return Flags{UP: b&FlagUP != 0, UV: b&FlagUV != 0, BE: b&FlagBE != 0, BS: b&FlagBS != 0}
}

// Credential é o que se guarda de uma passkey registrada (BK-O28).
type Credential struct {
	ID        []byte
	PublicKey []byte // PKIX DER
	Alg       int
	SignCount uint32
	AAGUID    [16]byte
	Flags     Flags
}

// Assertion é o resultado de uma asserção válida.
type Assertion struct {
	SignCount uint32
	Flags     Flags
}

func (c Config) allowed(alg int) bool {
	algs := c.Algs
	if len(algs) == 0 {
		algs = []int{AlgES256, AlgEdDSA, AlgRS256}
	}
	for _, a := range algs {
		if a == alg {
			return true
		}
	}
	return false
}

func (c Config) checkClientData(cdj []byte, typ string, challenge []byte) error {
	if c.RPID == "" || len(c.Origins) == 0 {
		return ErrConfig
	}
	if len(cdj) > 4096 {
		return ErrClientData
	}
	obj, err := jsonstrict.ParseObject(string(cdj))
	if err != nil {
		return ErrClientData
	}
	t, ok1 := obj["type"].(string)
	chal, ok2 := obj["challenge"].(string)
	org, ok3 := obj["origin"].(string)
	if !ok1 || !ok2 || !ok3 {
		return ErrClientData
	}
	if t != typ {
		return ErrType
	}
	got, err := base64.RawURLEncoding.DecodeString(chal)
	if err != nil || len(challenge) == 0 || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return ErrChallenge
	}
	if co, present := obj["crossOrigin"]; present {
		if b, ok := co.(bool); !ok || b {
			return ErrOrigin
		}
	}
	if _, present := obj["topOrigin"]; present {
		return ErrOrigin
	}
	for _, o := range c.Origins {
		if o == org {
			return nil
		}
	}
	return ErrOrigin
}

type authData struct {
	rpIDHash []byte
	flags    byte
	count    uint32
	cred     *Credential
}

func (c Config) parseAuthData(b []byte, wantAttested bool) (authData, error) {
	if len(b) < 37 {
		return authData{}, ErrAuthData
	}
	ad := authData{rpIDHash: b[:32], flags: b[32], count: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	attested := ad.flags&FlagAT != 0
	if attested != wantAttested {
		return authData{}, ErrAuthData
	}
	if attested {
		if len(rest) < 18 {
			return authData{}, ErrAuthData
		}
		cred := &Credential{}
		copy(cred.AAGUID[:], rest[:16])
		l := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if l < 16 || l > 1023 || len(rest) < l {
			return authData{}, ErrAuthData
		}
		cred.ID = append([]byte(nil), rest[:l]...)
		rest = rest[l:]
		key, n, err := decodeCBOR(rest, 0)
		if err != nil {
			return authData{}, ErrAuthData
		}
		rest = rest[n:]
		if cred.PublicKey, cred.Alg, err = c.coseToPKIX(key); err != nil {
			return authData{}, err
		}
		ad.cred = cred
	}
	if ad.flags&FlagED != 0 {
		_, n, err := decodeCBOR(rest, 0)
		if err != nil {
			return authData{}, ErrAuthData
		}
		rest = rest[n:]
	}
	if len(rest) != 0 {
		return authData{}, ErrAuthData
	}
	want := sha256.Sum256([]byte(c.RPID))
	if subtle.ConstantTimeCompare(ad.rpIDHash, want[:]) != 1 {
		return authData{}, ErrRPID
	}
	if ad.flags&FlagUP == 0 {
		return authData{}, ErrUserPresence
	}
	if ad.flags&FlagUV == 0 {
		return authData{}, ErrUserVerification
	}
	// BS sem BE é inconsistente (WebAuthn §6.1.3).
	if ad.flags&FlagBS != 0 && ad.flags&FlagBE == 0 {
		return authData{}, ErrAuthData
	}
	return ad, nil
}

func coseInt(m cborMap, k int) (int64, bool) {
	v, ok := m.get(k)
	if !ok {
		return 0, false
	}
	return asInt(v)
}

func coseBytes(m cborMap, k int) ([]byte, bool) {
	v, ok := m.get(k)
	if !ok {
		return nil, false
	}
	b, ok := v.([]byte)
	return b, ok
}

// coseToPKIX valida a chave COSE e devolve o PKIX DER e o algoritmo.
func (c Config) coseToPKIX(v any) ([]byte, int, error) {
	m, ok := v.(cborMap)
	if !ok {
		return nil, 0, ErrKey
	}
	kty, ok1 := coseInt(m, 1)
	alg64, ok2 := coseInt(m, 3)
	if !ok1 || !ok2 || alg64 < -65536 || alg64 > 65536 {
		return nil, 0, ErrKey
	}
	alg := int(alg64)
	if !c.allowed(alg) {
		return nil, 0, ErrAlgorithm
	}
	var pub any
	switch {
	case alg == AlgES256 && kty == 2:
		crv, _ := coseInt(m, -1)
		x, okx := coseBytes(m, -2)
		y, oky := coseBytes(m, -3)
		if crv != 1 || !okx || !oky || len(x) != 32 || len(y) != 32 {
			return nil, 0, ErrKey
		}
		k, err := ecdsa.ParseUncompressedPublicKey(ellipticP256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, 0, ErrKey
		}
		pub = k
	case alg == AlgEdDSA && kty == 1:
		crv, _ := coseInt(m, -1)
		x, okx := coseBytes(m, -2)
		if crv != 6 || !okx || len(x) != ed25519.PublicKeySize {
			return nil, 0, ErrKey
		}
		pub = ed25519.PublicKey(append([]byte(nil), x...))
	case alg == AlgRS256 && kty == 3:
		n, okn := coseBytes(m, -1)
		e, oke := coseBytes(m, -2)
		if !okn || !oke || len(e) == 0 || len(e) > 4 || e[0] == 0 || len(n) == 0 || n[0] == 0 {
			return nil, 0, ErrKey
		}
		var ev int
		for _, b := range e {
			ev = ev<<8 | int(b)
		}
		k := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ev}
		if k.N.BitLen() < 2048 || k.N.BitLen() > 8192 || ev < 3 || ev%2 == 0 || ev > 1<<31-1 {
			return nil, 0, ErrKey
		}
		pub = k
	default:
		return nil, 0, ErrKey
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, 0, ErrKey
	}
	return der, alg, nil
}

// Formatos de atestação registrados (IANA). A declaração é ignorada (tratada como `none`), mas um formato
// desconhecido é recusado, e `none` exige attStmt vazio.
var knownFormats = map[string]bool{"none": true, "packed": true, "tpm": true, "android-key": true,
	"android-safetynet": true, "fido-u2f": true, "apple": true, "compound": true}

// VerifyRegistration confere uma cerimônia de criação (§7.1) contra o desafio emitido. rawID é o `rawId`
// que o navegador enviou; precisa ser o mesmo id do authenticatorData.
func (c Config) VerifyRegistration(challenge, rawID, clientDataJSON, attestationObject []byte) (Credential, error) {
	if err := c.checkClientData(clientDataJSON, "webauthn.create", challenge); err != nil {
		return Credential{}, err
	}
	if len(attestationObject) > 16384 {
		return Credential{}, ErrCBOR
	}
	v, err := decodeCBORExact(attestationObject)
	if err != nil {
		return Credential{}, err
	}
	m, ok := v.(cborMap)
	if !ok {
		return Credential{}, ErrCBOR
	}
	if len(m.keys) != 3 {
		return Credential{}, ErrCBOR
	}
	fmtV, _ := m.get("fmt")
	f, ok := fmtV.(string)
	if !ok || !knownFormats[f] {
		return Credential{}, ErrCBOR
	}
	stV, _ := m.get("attStmt")
	st, isMap := stV.(cborMap)
	if !isMap || (f == "none" && len(st.keys) != 0) {
		return Credential{}, ErrCBOR
	}
	raw, ok := m.get("authData")
	adb, isBytes := raw.([]byte)
	if !ok || !isBytes {
		return Credential{}, ErrCBOR
	}
	ad, err := c.parseAuthData(adb, true)
	if err != nil {
		return Credential{}, err
	}
	cred := *ad.cred
	if subtle.ConstantTimeCompare(rawID, cred.ID) != 1 {
		return Credential{}, ErrCredentialID
	}
	cred.SignCount = ad.count
	cred.Flags = parseFlags(ad.flags)
	return cred, nil
}

// VerifyAssertion confere uma asserção (§7.2) contra o desafio emitido e a credencial guardada.
func (c Config) VerifyAssertion(challenge []byte, cred Credential, clientDataJSON, authenticatorData, signature []byte) (Assertion, error) {
	if err := c.checkClientData(clientDataJSON, "webauthn.get", challenge); err != nil {
		return Assertion{}, err
	}
	ad, err := c.parseAuthData(authenticatorData, false)
	if err != nil {
		return Assertion{}, err
	}
	if !c.allowed(cred.Alg) {
		return Assertion{}, ErrAlgorithm
	}
	pub, err := x509.ParsePKIXPublicKey(cred.PublicKey)
	if err != nil {
		return Assertion{}, ErrKey
	}
	h := sha256.Sum256(clientDataJSON)
	msg := append(append(make([]byte, 0, len(authenticatorData)+32), authenticatorData...), h[:]...)
	if !verifySig(cred.Alg, pub, msg, signature) {
		return Assertion{}, ErrSignature
	}
	// §7.2 passo 22: se algum lado é diferente de zero, o novo precisa ser maior.
	if (ad.count != 0 || cred.SignCount != 0) && ad.count <= cred.SignCount {
		return Assertion{}, ErrCounter
	}
	return Assertion{SignCount: ad.count, Flags: parseFlags(ad.flags)}, nil
}

func verifySig(alg int, pub any, msg, sig []byte) bool {
	switch alg {
	case AlgES256:
		k, ok := pub.(*ecdsa.PublicKey)
		d := sha256.Sum256(msg)
		return ok && ecdsa.VerifyASN1(k, d[:], sig)
	case AlgEdDSA:
		k, ok := pub.(ed25519.PublicKey)
		return ok && len(sig) == ed25519.SignatureSize && ed25519.Verify(k, msg, sig)
	case AlgRS256:
		k, ok := pub.(*rsa.PublicKey)
		d := sha256.Sum256(msg)
		return ok && rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], sig) == nil
	}
	return false
}

func validUTF8(s string) bool { return utf8.ValidString(s) }

// SameKey diz se duas credenciais têm a mesma chave pública.
func SameKey(a, b Credential) bool { return bytes.Equal(a.PublicKey, b.PublicKey) }
