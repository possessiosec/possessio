// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"testing"
)

// O sub número é escrito como o encoding/json escreveria (é assim que um backend comum o lê).
func TestSubTextNumberMatchesBackend(t *testing.T) {
	for _, f := range []float64{0, 1, -1, 1.5, 123456789, 1e20, 1e21, 1.5e21, 1e-6, 1e-7, -2.5e-9, 1e100, math.MaxFloat64, math.SmallestNonzeroFloat64} {
		want, _ := json.Marshal(f)
		if got := subText(f); got != string(want) {
			t.Errorf("%v: %q, quer %q", f, got, want)
		}
	}
	for _, i := range []int64{0, 7, -7, math.MaxInt64, math.MinInt64} {
		want, _ := json.Marshal(i)
		if got := subText(i); got != string(want) {
			t.Errorf("%v: %q, quer %q", i, got, want)
		}
	}
	for _, v := range []any{nil, true, map[string]any{}, []any{}} {
		if subText(v) != "" {
			t.Errorf("%v devia ficar vazio", v)
		}
	}
}

func TestProofHeaderAmbiguousIsUnknown(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) + ".e30.sig" }
	good := `{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}`
	if jkt, unk := unverifiedProofJKT(enc(good)); jkt == "" || unk {
		t.Fatalf("cabeçalho bom: %q %v", jkt, unk)
	}
	for _, h := range []string{
		`{"jwk":{"kty":"EC"},"jwk":{"kty":"EC"}}`, // repetido
		`{"JWK":{"kty":"EC"},"jwk":1,"jwk":2}`,
		`{"jwk":1,"jwk":2}`,   // escape + repetição
		`{"jwk":{"kty":"EC",`, // cortado
	} {
		if _, unk := unverifiedProofJKT(enc(h)); !unk {
			t.Errorf("%s: devia ser não sei", h)
		}
	}
	for _, h := range []string{`{"typ":"dpop+jwt"}`, `{"a":1,"a":2}`, `not json`} {
		if jkt, unk := unverifiedProofJKT(enc(h)); jkt != "" || unk {
			t.Errorf("%s: sem chave, devia ser vazio", h)
		}
	}
}
