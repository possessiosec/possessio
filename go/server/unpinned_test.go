// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"strings"
	"testing"
	"time"
)

// Cada teste fixa uma checagem que podia ser apagada ou trocada no código sem que nenhum teste visse.

func TestX5tS256FromHexRefusesOtherLengths(t *testing.T) {
	for _, h := range []string{"", "ab", strings.Repeat("a", 62), strings.Repeat("a", 66), strings.Repeat("g", 64)} {
		if v, err := X5tS256FromHex(h); err == nil {
			t.Errorf("%q virou %q", h, v)
		}
	}
	if v, err := X5tS256FromHex(strings.Repeat("0a", 32)); err != nil || len(v) != 43 {
		t.Error(v, err)
	}
}

// "nonce": null é ausência de nonce: passa quando o servidor não exige um, e é recusado quando exige.
func TestNullNonceIsAbsent(t *testing.T) {
	k := fuzzKey(t)
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	proof := func(nonce string) string {
		return es256(k, `{"alg":"ES256","typ":"dpop+jwt","jwk":{"kty":"EC","crv":"P-256","x":"`+b64(pub[1:33])+`","y":"`+b64(pub[33:])+`"}}`,
			`{"htm":"GET","htu":"https://a.example/x","iat":1700000000,"jti":"0123456789abcdef0123"`+nonce+`}`)
	}
	for _, c := range []struct {
		nonce   string
		require bool
		ok      bool
	}{{``, false, true}, {`,"nonce":null`, false, true}, {`,"nonce":1`, false, false}, {`,"nonce":null`, true, false}} {
		v := NewValidator(ValidatorConfig{Clock: func() time.Time { return time.Unix(1700000000, 0) }, Nonces: setOf{"n": true}, RequireNonce: c.require})
		if _, err := v.Check(DPoPRequest{DPoP: []string{proof(c.nonce)}, Method: "GET", HTU: "https://a.example/x"}); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
