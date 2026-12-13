// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"encoding/base64"
	"testing"
)

// Valores de referência do gerador (SplitMix64) e dos dados fictícios: a mesma semente dá sempre os mesmos bits.
func TestRngMatchesReference(t *testing.T) {
	r := &rng{seed: 1}
	if a, b, c, d, e, f := r.int32(), r.intn(4), r.intn(10), r.float64(), r.bool(), r.uint64(); a != 246745853 || b != 1 || c != 1 ||
		d != 0.4443592170557721 || e || f != 14072917602864530048 { // -4373826470845021568 como int64 com sinal
		t.Fatal(a, b, c, d, e, f)
	}
}

func TestBodyMatchesReference(t *testing.T) {
	r := responder(t, &fixedClock{t0})
	got := r.Respond(NewSessionState("s1", "src", t0), "GET", "/v1/customers/6f1c2b9e-7b4a-4f3e-9a1d-2c3b4d5e6f70", plan(Hold))
	want := `{"id":"6f1c2b9e-7b4a-4f3e-9a1d-2c3b4d5e6f70","name":"Rilo Banosa Dino","email":"midiceravuce90@example.net","taxId":"99913704343","birthDate":"1978-02-28","status":"BLOCKED","accountNumber":"9993499060","sessionToken":"` + base64.RawURLEncoding.EncodeToString([]byte("\xc4\xe0\xeb\x02\x91\xdf\xa9\x4d\x09\x9c\x18\xa0\xdd\x36\xbf\x84\x8a\x02\x8d\x7b\xa7\xc5\x0e\x4d")) + `"}` // sessionToken: 12 bytes de nonce e 12 de HMAC do oráculo
	if string(got.Body) != want {
		t.Fatalf("%s", got.Body)
	}
}
