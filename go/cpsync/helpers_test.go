// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

type tsigner struct {
	key  *ecdsa.PrivateKey
	role string
	dlg  string
}

func privFromJWK(t testing.TB, j map[string]any) *ecdsa.PrivateKey {
	t.Helper()
	pub, err := server.P256PublicKey(map[string]any{"kty": "EC", "crv": "P-256", "x": j["x"], "y": j["y"]})
	if err != nil {
		t.Fatal(err)
	}
	d, err := b64u.DecodeString(j["d"].(string))
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		t.Fatal(err)
	}
	if !k.PublicKey.Equal(pub) {
		t.Fatal("d não corresponde a x, y do JWK")
	}
	return k
}

func pubJWK(k *ecdsa.PrivateKey) map[string]any {
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64u.EncodeToString(x), "y": b64u.EncodeToString(y)}
}

func es256(t testing.TB, k *ecdsa.PrivateKey, input string) string {
	t.Helper()
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return b64u.EncodeToString(sig)
}

func canon(t testing.TB, v map[string]any) string {
	t.Helper()
	s, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signBundle(t testing.TB, payload map[string]any, signers ...tsigner) []byte {
	t.Helper()
	p := b64u.EncodeToString([]byte(canon(t, payload)))
	out := `{"payload":"` + p + `","signatures":[`
	for i, s := range signers {
		jwk := pubJWK(s.key)
		kid, _ := server.Thumbprint(jwk)
		h := map[string]any{"alg": "ES256", "typ": "possessio-cp+jws", "role": s.role, "kid": kid, "jwk": jwk}
		if s.dlg != "" {
			h["dlg"] = s.dlg
		}
		ph := b64u.EncodeToString([]byte(canon(t, h)))
		if i > 0 {
			out += ","
		}
		out += `{"protected":"` + ph + `","signature":"` + es256(t, s.key, ph+"."+p) + `"}`
	}
	return []byte(out + "]}")
}

// fixture monta piso, chaves e payload a partir do arquivo de contrato, com o relógio em now.
type fixture struct {
	floor   *Floor
	initial *State
	control tsigner
	local   tsigner
	now     time.Time
}

func newFixture(t testing.TB) fixture {
	cf := loadContract(t)
	fl, err := FloorFromJSON(cf.floor, cf.org)
	if err != nil {
		t.Fatal(err)
	}
	st, err := StateFromJSON(cf.initial)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{floor: fl, initial: st, now: time.Unix(cf.now, 0),
		control: tsigner{key: privFromJWK(t, cf.keys["controlPlanePrivate"].(map[string]any)), role: "control", dlg: cf.dlg},
		local:   tsigner{key: privFromJWK(t, cf.keys["localPrivate"].(map[string]any)), role: "local"}}
}

func (f fixture) payload(version int64, issued, next time.Time, routes ...any) map[string]any {
	if len(routes) == 0 {
		routes = []any{map[string]any{"id": "pix", "match": "/pix/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"},
			map[string]any{"id": "accounts", "match": "/accounts/**", "require": "dpop"}}
	}
	return map[string]any{"v": int64(1), "org": "acme", "version": version, "issued": issued.Unix(), "nextUpdate": next.Unix(),
		"policy": map[string]any{"antiDowngrade": true, "routes": routes},
		"jwks": map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "idp-1", "alg": "ES256", "use": "sig",
			"x": "8kqFcUbWzXKWxoAmWVe3F056lS-bAIYvmD-K_NFgzIs", "y": "NSpNL9do2xrFc6zP_cZb7jT4ZxvYHRsrTnsVdyePmrs"}}}}
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
