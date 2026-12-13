// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package server é o possessio-server (validador DPoP, vínculos, token, JWKS, asserção).
// O comportamento é fixado por spec/contract/validator-cases.json.
package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"unicode/utf16"
)

var errB64 = errors.New("base64url inválido")

// b64 é base64url sem padding.
func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func sha256Sum(data []byte) []byte { h := sha256.Sum256(data); return h[:] }

func isB64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

// decodeStrictAlphabet: só o alfabeto base64url, sem padding . Ignora bits finais
// diferentes de zero.
func decodeStrictAlphabet(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		if !isB64URLChar(s[i]) {
			return nil, errB64
		}
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// decodeJavaURL imita Base64.getUrlDecoder(): padding opcional, mas correto quando presente.
func decodeJavaURL(s string) ([]byte, error) {
	t := strings.TrimRight(s, "=")
	pad := len(s) - len(t)
	if pad > 2 {
		return nil, errB64
	}
	if pad > 0 && (len(t)+pad)%4 != 0 {
		return nil, errB64
	}
	for i := 0; i < len(t); i++ {
		if !isB64URLChar(t[i]) {
			return nil, errB64
		}
	}
	return base64.RawURLEncoding.DecodeString(t)
}

// constantTimeEquals compara os bytes UTF-8, em tempo constante.
func constantTimeEquals(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// utf16Len é o comprimento em unidades UTF-16.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// javaASCII codifica em ASCII: caractere fora do ASCII vira '?'.
func javaASCII(s string) []byte {
	out := make([]byte, 0, len(s))
	for i, r := range s {
		if r < 0x80 {
			out = append(out, s[i]) // rune ASCII ocupa um byte: copia o byte, sem conversão
		} else {
			for k := utf16.RuneLen(r); k > 0; k-- {
				out = append(out, '?')
			}
		}
	}
	return out
}

// owsTrim tira só o OWS em volta de um valor de cabeçalho: SP e HTAB (RFC 9110 §5.5). Antes
// aparava tudo até 0x20, inclusive NUL, CR, LF e VT, e aceitava o valor com eles.
func owsTrim(s string) string { return strings.Trim(s, " \t") }

// Ath é base64url(SHA-256(access token em ASCII)).
func Ath(accessToken string) string { return b64(sha256Sum(javaASCII(accessToken))) }

// Sha256B64 é base64url(SHA-256(texto)), para identificar configuração e encadear o log de decisão.
func Sha256B64(text string) string { return b64(sha256Sum([]byte(text))) }
