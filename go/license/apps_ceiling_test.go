// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"testing"

	"possessiosec.com/possessio/go/applimit"
)

// BK-CD92, BK-LC10: a licença limita abaixo do teto do produto e só avisa; uma licença acima do teto não abre nada
// além dele (o apps.env com mais de applimit.Max aplicações é recusado antes, pelo apps.sh e pela console).
func TestLicenseAppsBelowTheCeiling(t *testing.T) {
	k := key(t)
	r := roots(t, k)
	c := claims(TierPaid)
	c.MaxApps = 10
	ten, err := Verify(issue(t, k, c), r)
	if err != nil {
		t.Fatal(err)
	}
	c.MaxApps = 500
	big, err := Verify(issue(t, k, c), r)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		l    *License
		apps int64
		want string
	}{
		{ten, 10, StatusValid}, {ten, 11, StatusOverLimit}, {ten, applimit.Max, StatusOverLimit}, {big, applimit.Max, StatusValid},
	} {
		if e := Evaluate(tc.l, "", Usage{Devices: 1, Apps: tc.apps}, t0); e.Status != tc.want {
			t.Errorf("licença de %d, %d aplicações: %s, quero %s", tc.l.MaxApps, tc.apps, e.Status, tc.want)
		}
	}
}
