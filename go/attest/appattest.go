// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"regexp"
	"time"
)

// MaxAppAttestObject é o maior objeto de atestação aceito.
const MaxAppAttestObject = 64 * 1024

var (
	appAttestNonceOID = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
	aaguidProduction  = append([]byte("appattest"), make([]byte, 7)...)
	aaguidDevelopment = []byte("appattestdevelop")
	teamIDPattern     = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	bundleIDPattern   = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	errClientDataHash = errors.New("clientDataHash de 32 bytes")
)

// AppAttestEnvironment é o ambiente indicado pelo aaguid.
type AppAttestEnvironment string

const (
	Production  AppAttestEnvironment = "production"
	Development AppAttestEnvironment = "development"
)

// AppAttestConfig configura o verificador. Em produção, Roots é só AppleAppAttestationRoot e AllowDevelopment
// fica desligado.
type AppAttestConfig struct {
	TeamID           string // Team ID da Apple, 10 caracteres
	BundleID         string
	Roots            []*x509.Certificate
	AllowDevelopment bool // aceita appattestdevelop
}

// AppAttestResult é o App Attest aceito. Guarde KeyID e PublicKey para conferir asserções depois; o recibo vai sem
// verificação para quem quiser consultar a Apple (BK-B16).
type AppAttestResult struct {
	KeyID       string
	PublicKey   *ecdsa.PublicKey
	Environment AppAttestEnvironment
	Receipt     []byte
}

// AppAttestVerifier verifica apple-appattest (BK-B16), na ordem da Apple: cadeia até a raiz configurada, nonce,
// keyId, rpId, contador, ambiente e id da credencial.
type AppAttestVerifier struct {
	cfg     AppAttestConfig
	anchors *anchors
	rpID    []byte
}

// NewAppAttestVerifier valida a configuração.
func NewAppAttestVerifier(c AppAttestConfig) (*AppAttestVerifier, error) {
	if !teamIDPattern.MatchString(c.TeamID) {
		return nil, errors.New("teamId inválido")
	}
	if !bundleIDPattern.MatchString(c.BundleID) {
		return nil, errors.New("bundleId inválido")
	}
	a, err := newAnchors(c.Roots)
	if err != nil {
		return nil, err
	}
	return &AppAttestVerifier{cfg: c, anchors: a, rpID: sha([]byte(c.TeamID + "." + c.BundleID))}, nil
}

// Verify confere o objeto devolvido por DCAppAttestService.attestKey. keyID é o identificador enviado pelo app
// (base64 padrão, como a Apple devolve); clientDataHash é o hash recalculado pelo servidor (BK-B15).
func (v *AppAttestVerifier) Verify(object []byte, keyID string, clientDataHash []byte, now time.Time) (*AppAttestResult, error) {
	if len(clientDataHash) != 32 {
		return nil, errClientDataHash
	}
	if len(object) == 0 || len(object) > MaxAppAttestObject {
		return nil, refuse(Malformed)
	}
	parsed, err := cborDecode(object)
	top, ok := parsed.(map[any]any)
	if err != nil || !ok || len(top) != 3 {
		return nil, refuse(Malformed)
	}
	fmtName, ok1 := top["fmt"].(string)
	stmt, ok2 := top["attStmt"].(map[any]any)
	authData, ok3 := top["authData"].([]byte)
	if !ok1 || !ok2 || !ok3 {
		return nil, refuse(Malformed)
	}
	if fmtName != "apple-appattest" {
		return nil, refuse(Format)
	}
	x5c, ok1 := stmt["x5c"].([]any)
	receipt, ok2 := stmt["receipt"].([]byte)
	if !ok1 || len(x5c) < 2 || !ok2 {
		return nil, refuse(Malformed)
	}
	ders := make([][]byte, 0, len(x5c))
	for _, o := range x5c {
		d, ok := o.([]byte)
		if !ok {
			return nil, refuse(Malformed)
		}
		ders = append(ders, d)
	}
	// 1. Cadeia até a raiz configurada.
	chain, err := parseChain(ders)
	if err != nil {
		return nil, err
	}
	if err := v.anchors.verify(chain, now); err != nil {
		return nil, err
	}
	leaf := chain[0]
	// 2. Nonce = SHA-256(authData ‖ clientDataHash) na extensão da folha.
	nonce, err := leafNonce(leaf)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(nonce, sha(authData, clientDataHash)) != 1 {
		return nil, refuse(Nonce)
	}
	// 3 e 4. keyId = SHA-256 da chave pública da folha.
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, refuse(Malformed)
	}
	point, err := uncompressedPoint(pub)
	if err != nil {
		return nil, refuse(Malformed)
	}
	keyHash := sha(point)
	sent := decodeStd(keyID)
	if sent == nil || subtle.ConstantTimeCompare(keyHash, sent) != 1 {
		return nil, refuse(KeyID)
	}
	// 5..8. authData: rpIdHash, flags, contador, aaguid, id da credencial e a chave COSE.
	if len(authData) < 37+16+2 {
		return nil, refuse(Malformed)
	}
	if subtle.ConstantTimeCompare(authData[:32], v.rpID) != 1 {
		return nil, refuse(RPID)
	}
	flags := authData[32]
	// AT (0x40) obrigatória; ED (0x80) só com o mapa de extensões depois da chave COSE.
	if flags&0x40 == 0 {
		return nil, refuse(Malformed)
	}
	hasExtensions := flags&0x80 != 0
	if authData[33]|authData[34]|authData[35]|authData[36] != 0 {
		return nil, refuse(Counter)
	}
	aaguid := authData[37:53]
	var env AppAttestEnvironment
	switch {
	case bytes.Equal(aaguid, aaguidProduction):
		env = Production
	case bytes.Equal(aaguid, aaguidDevelopment) && v.cfg.AllowDevelopment:
		env = Development
	default:
		return nil, refuse(Environment)
	}
	credLen := int(authData[53])<<8 | int(authData[54])
	if len(authData) < 55+credLen {
		return nil, refuse(Malformed)
	}
	if subtle.ConstantTimeCompare(authData[55:55+credLen], keyHash) != 1 {
		return nil, refuse(KeyID)
	}
	rest := authData[55+credLen:]
	coseLen, err := cborFirstLength(rest)
	if err != nil {
		return nil, refuse(Malformed)
	}
	coseAny, err := cborDecode(rest[:coseLen])
	cose, ok := coseAny.(map[any]any)
	if err != nil || !ok {
		return nil, refuse(Malformed)
	}
	extensions := rest[coseLen:]
	if hasExtensions != (len(extensions) > 0) {
		return nil, refuse(Malformed)
	}
	// As extensões (versão do bundle, categoria de validação) não decidem nada; só o formato é conferido.
	if hasExtensions {
		e, err := cborDecode(extensions)
		m, ok := e.(map[any]any)
		if err != nil || !ok {
			return nil, refuse(Malformed)
		}
		for k := range m {
			if _, ok := k.(string); !ok {
				return nil, refuse(Malformed)
			}
		}
	}
	x, okx := cose[int64(-2)].([]byte)
	y, oky := cose[int64(-3)].([]byte)
	if cose[int64(1)] != int64(2) || cose[int64(3)] != int64(-7) || cose[int64(-1)] != int64(1) || !okx || !oky || len(x) != 32 || len(y) != 32 {
		return nil, refuse(Malformed)
	}
	if subtle.ConstantTimeCompare(point[1:33], x) != 1 || subtle.ConstantTimeCompare(point[33:], y) != 1 {
		return nil, refuse(KeyID)
	}
	return &AppAttestResult{KeyID: keyID, PublicKey: pub, Environment: env, Receipt: append([]byte(nil), receipt...)}, nil
}

// decodeStd aceita base64 padrão com ou sem preenchimento; nil se não for base64.
func decodeStd(s string) []byte {
	if s == "" {
		return nil
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(s); err == nil {
		return b
	}
	if b, err := base64.RawStdEncoding.Strict().DecodeString(s); err == nil {
		return b
	}
	return nil
}

// leafNonce lê SEQUENCE { [1] EXPLICIT OCTET STRING (32) } da extensão 1.2.840.113635.100.8.2.
func leafNonce(leaf *x509.Certificate) ([]byte, error) {
	var raw []byte
	for _, e := range leaf.Extensions {
		if e.Id.Equal(appAttestNonceOID) {
			raw = e.Value
			break
		}
	}
	if raw == nil {
		return nil, refuse(Malformed)
	}
	seq, err := derOne(raw)
	if err != nil || !seq.is(derUniversal, 16) {
		return nil, refuse(Malformed)
	}
	kids, err := seq.children()
	if err != nil {
		return nil, refuse(Malformed)
	}
	for _, e := range kids {
		if e.is(derContext, 1) && e.constructed {
			o, err := derOne(e.content)
			if err != nil {
				return nil, refuse(Malformed)
			}
			if o.is(derUniversal, 4) && len(o.content) == 32 {
				return o.content, nil
			}
		}
	}
	return nil, refuse(Malformed)
}

// uncompressedPoint é o ponto X9.62 não comprimido (65 bytes) de uma chave P-256.
func uncompressedPoint(k *ecdsa.PublicKey) ([]byte, error) {
	e, err := k.ECDH()
	if err != nil {
		return nil, err
	}
	b := e.Bytes()
	if len(b) != 65 {
		return nil, errors.New("ponto P-256 inesperado")
	}
	return b, nil
}

// UncompressedPoint é o ponto X9.62 não comprimido de uma chave P-256; o SHA-256 dele é o keyId do App Attest.
func UncompressedPoint(k *ecdsa.PublicKey) ([]byte, error) { return uncompressedPoint(k) }
