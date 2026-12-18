// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

// S-0063: PS256 e EdDSA (FAPI 2.0 §5.4.1), lista branca de algoritmos (RFC 8725 §3.1) e alg do JWK respeitado.
func TestTokenVerifierAlgs(t *testing.T) {
	u := base64.RawURLEncoding
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ek, _ := ed25519.GenerateKey(rand.Reader)
	n, e := u.EncodeToString(rk.N.Bytes()), u.EncodeToString(big.NewInt(int64(rk.E)).Bytes())
	jwks, _ := json.Marshal(map[string]any{"keys": []any{
		map[string]any{"kty": "RSA", "kid": "ps", "alg": "PS256", "n": n, "e": e},
		map[string]any{"kty": "RSA", "kid": "any", "n": n, "e": e},
		map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": u.EncodeToString(ek.Public().(ed25519.PublicKey))},
		map[string]any{"kty": "OKP", "crv": "Ed448", "kid": "ed448", "x": u.EncodeToString(make([]byte, 57))},
	}})
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	clock := Clock(func() time.Time { return now })
	mk := func(alg, kid string) string {
		h, _ := json.Marshal(map[string]any{"alg": alg, "kid": kid, "typ": "at+jwt"})
		p, _ := json.Marshal(map[string]any{"exp": now.Unix() + 60, "sub": "s"})
		in := u.EncodeToString(h) + "." + u.EncodeToString(p)
		sum := sha256.Sum256([]byte(in))
		var sig []byte
		switch alg {
		case "PS256":
			sig, _ = rsa.SignPSS(rand.Reader, rk, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		case "RS256":
			sig, _ = rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, sum[:])
		case "EdDSA":
			sig = ed25519.Sign(ek, []byte(in))
		}
		return in + "." + u.EncodeToString(sig)
	}
	all := map[string]bool{"RS256": true, "PS256": true, "ES256": true, "EdDSA": true}
	cases := []struct {
		name, alg, kid string
		algs           map[string]bool
		reason         string
	}{
		{"PS256", "PS256", "ps", all, ""},
		{"EdDSA", "EdDSA", "ed", all, ""},
		{"RS256 com chave sem alg", "RS256", "any", all, ""},
		{"PS256 com chave sem alg", "PS256", "any", all, ""},
		{"RS256 na chave publicada para PS256", "RS256", "ps", all, "UNKNOWN_KEY"},
		{"PS256 fora do padrão", "PS256", "ps", nil, "ALG"},
		{"EdDSA fora da lista", "EdDSA", "ed", map[string]bool{"PS256": true}, "ALG"},
		{"none", "none", "ps", all, "ALG"},
		{"Ed448 não carrega", "EdDSA", "ed448", all, "UNKNOWN_KEY"},
	}
	for _, c := range cases {
		v := &TokenVerifier{Keys: NewJwksResolver(func() (string, error) { return string(jwks), nil }, time.Second, clock), Clock: clock, Algs: c.algs}
		tok := mk(c.alg, c.kid)
		if c.alg == "none" {
			tok = mk("PS256", "ps")
			h, _ := json.Marshal(map[string]any{"alg": "none", "kid": "ps"})
			tok = u.EncodeToString(h) + tok[len(u.EncodeToString([]byte(`{"alg":"PS256","kid":"ps","typ":"at+jwt"}`))):]
		}
		_, alg, err := v.VerifyAlg(tok)
		got := ""
		if err != nil {
			got = err.(*TokenError).Reason
		}
		if got != c.reason || (err == nil && alg != c.alg) {
			t.Errorf("%s: motivo %q alg %q, esperado %q", c.name, got, alg, c.reason)
		}
	}
}
