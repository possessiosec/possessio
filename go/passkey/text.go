// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

var b64u = base64.RawURLEncoding

func sha256b64u(b []byte) string {
	h := sha256.Sum256(b)
	return b64u.EncodeToString(h[:])
}

// constantTimeEqual compara em tempo constante; vazio nunca confere.
func constantTimeEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// isThumbprint: 43 caracteres base64url, com os 2 bits de sobra do último em zero (BK-J3).
func isThumbprint(s string) bool {
	if len(s) != 43 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	for i := 0; i < len("AEIMQUYcgkosw048"); i++ {
		if s[42] == "AEIMQUYcgkosw048"[i] {
			return true
		}
	}
	return false
}
