// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import "testing"

// S-0063: mtls e dpop não se comparam; dpop-or-mtls é mais fraco que cada um. Nenhum dos dois cobre dbsc-or-dpop:
// aceitam token preso ao certificado sem DPoP nem sessão (Suite/RequireOrder.lean).
func TestStrongerSenderConstrained(t *testing.T) {
	for _, c := range []struct {
		n, o string
		want bool
	}{
		{"mtls", "dpop-or-mtls", true}, {"dpop", "dpop-or-mtls", true}, {"dpop+device+mtls", "mtls", true},
		{"dpop-or-mtls", "dpop", false}, {"dpop-or-mtls", "mtls", false}, {"mtls", "dpop", false}, {"dpop", "mtls", false},
		{"dpop+device", "mtls", false}, {"mtls", "dpop+device", false}, {"dpop-or-mtls", "dbsc-or-dpop", false}, {"mtls", "dbsc-or-dpop", false},
		{"dbsc", "dpop-or-mtls", false},
	} {
		if got := stronger(c.n, c.o); got != c.want {
			t.Errorf("stronger(%s, %s) = %v", c.n, c.o, got)
		}
	}
}
