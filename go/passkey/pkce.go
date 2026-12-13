// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import "errors"

// ErrInvalidVerifier — code_verifier fora de 43..128 caracteres não reservados.
var ErrInvalidVerifier = errors.New("passkey: code_verifier fora do formato")

// IsValidVerifier — 43 a 128 caracteres de A-Z a-z 0-9 - . _ ~ (RFC 7636).
func IsValidVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

// ChallengeS256 devolve base64url(SHA-256(ASCII(verifier))); plain não existe aqui.
func ChallengeS256(verifier string) (string, error) {
	if !IsValidVerifier(verifier) {
		return "", ErrInvalidVerifier
	}
	return sha256b64u([]byte(verifier)), nil
}

// VerifyPKCE confere o verifier do pedido de token com o challenge guardado, em tempo constante.
func VerifyPKCE(verifier, storedChallenge string) bool {
	c, err := ChallengeS256(verifier)
	return err == nil && constantTimeEqual(c, storedChallenge)
}
