// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"errors"
	"strings"
)

var errJWK = errors.New("jwk inválido")

// Thumbprint é o JWK Thumbprint SHA-256 (RFC 7638) para EC, RSA, OKP e AKP (chave pós-quântica, membros
// obrigatórios alg, kty e pub, como em draft-ietf-cose-dilithium).
func Thumbprint(jwk map[string]any) (string, error) {
	var members []string
	switch jwk["kty"] {
	case "EC":
		members = []string{"crv", "kty", "x", "y"}
	case "RSA":
		members = []string{"e", "kty", "n"}
	case "OKP":
		members = []string{"crv", "kty", "x"}
	case "AKP":
		members = []string{"alg", "kty", "pub"}
	default:
		return "", errJWK
	}
	var sb strings.Builder
	sb.WriteByte('{')
	for i, m := range members {
		v, ok := jwk[m].(string)
		if !ok {
			return "", errJWK
		}
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('"')
		sb.WriteString(m)
		sb.WriteString(`":"`)
		sb.WriteString(strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`))
		sb.WriteByte('"')
	}
	sb.WriteByte('}')
	return b64(sha256Sum([]byte(sb.String()))), nil
}

// canonicalCoordinate: 43 caracteres base64url, sem padding, bits finais em zero (achado do Reversa).
func canonicalCoordinate(s string) ([]byte, error) { return canonicalBytes(s, 32) }

// canonicalBytes: valor de size bytes em base64url sem padding, bits finais em zero. P-256 tem 32 bytes (43
// caracteres), P-384 tem 48 (64 caracteres) e a chave ML-DSA-65 tem 1952.
func canonicalBytes(s string, size int) ([]byte, error) {
	if len(s) != (size*8+5)/6 {
		return nil, errJWK
	}
	b, err := decodeStrictAlphabet(s)
	if err != nil || len(b) != size || b64(b) != s {
		return nil, errJWK
	}
	return b, nil
}

// P256PublicKey importa uma chave pública EC P-256 de um JWK. Recusa membros privados, tamanhos errados e
// pontos fora da curva.
func P256PublicKey(value any) (*ecdsa.PublicKey, error) { return ecPublicKey(value, "P-256") }

// P384PublicKey importa uma chave pública EC P-384 de um JWK, com as mesmas recusas de P256PublicKey (S-0064).
func P384PublicKey(value any) (*ecdsa.PublicKey, error) { return ecPublicKey(value, "P-384") }

// ECPublicKeyFor importa a chave EC que o algoritmo JWS fixa: ES256 só com P-256 e ES384 só com P-384. A curva
// vem do alg aceito, nunca do jwk sozinho, para que uma chave de uma curva não passe com o alg da outra (BK-CA02).
func ECPublicKeyFor(alg string, value any) (*ecdsa.PublicKey, error) {
	switch alg {
	case "ES256":
		return P256PublicKey(value)
	case "ES384":
		return P384PublicKey(value)
	}
	return nil, errJWK
}

func ecPublicKey(value any, crv string) (*ecdsa.PublicKey, error) {
	jwk, ok := value.(map[string]any)
	if !ok {
		return nil, errJWK
	}
	if _, has := jwk["d"]; has {
		return nil, errJWK
	}
	if jwk["kty"] != "EC" || jwk["crv"] != crv {
		return nil, errJWK
	}
	size, curve, exchange, decode := 32, elliptic.P256(), ecdh.P256(), canonicalCoordinate
	if crv == "P-384" {
		size, curve, exchange = 48, elliptic.P384(), ecdh.P384()
		decode = func(s string) ([]byte, error) { return canonicalBytes(s, 48) }
	}
	xs, ok1 := jwk["x"].(string)
	ys, ok2 := jwk["y"].(string)
	if !ok1 || !ok2 {
		return nil, errJWK
	}
	xb, err := decode(xs)
	if err != nil {
		return nil, err
	}
	yb, err := decode(ys)
	if err != nil {
		return nil, err
	}
	// ecdh.NewPublicKey confere coordenadas < p e o ponto na curva.
	point := make([]byte, 0, 1+2*size)
	point = append(append(append(point, 4), xb...), yb...)
	if _, err := exchange.NewPublicKey(point); err != nil {
		return nil, errJWK
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, errJWK
	}
	return pub, nil
}

// MLDSA65PublicKey importa uma chave pública ML-DSA-65 (FIPS 204) de um JWK AKP: kty "AKP", alg "ML-DSA-65" e pub
// com os 1952 bytes da chave em base64url canônico. Recusa o membro privado (priv) e qualquer outro tamanho.
func MLDSA65PublicKey(value any) (*mldsa.PublicKey, error) {
	jwk, ok := value.(map[string]any)
	if !ok {
		return nil, errJWK
	}
	if _, has := jwk["priv"]; has {
		return nil, errJWK
	}
	if jwk["kty"] != "AKP" || jwk["alg"] != AlgMLDSA65 {
		return nil, errJWK
	}
	s, ok := jwk["pub"].(string)
	if !ok {
		return nil, errJWK
	}
	b, err := canonicalBytes(s, mldsa65PublicKeySize)
	if err != nil {
		return nil, err
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
	if err != nil {
		return nil, errJWK
	}
	return pub, nil
}

const mldsa65PublicKeySize = 1952

// Ed25519PublicKey importa uma chave pública Ed25519 de um JWK OKP (RFC 8037). Recusa membro privado, outra curva
// e x fora da forma canônica de 43 caracteres.
func Ed25519PublicKey(value any) (ed25519.PublicKey, error) {
	jwk, ok := value.(map[string]any)
	if !ok {
		return nil, errJWK
	}
	if _, has := jwk["d"]; has {
		return nil, errJWK
	}
	if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
		return nil, errJWK
	}
	xs, ok := jwk["x"].(string)
	if !ok {
		return nil, errJWK
	}
	xb, err := canonicalCoordinate(xs)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(xb), nil
}
