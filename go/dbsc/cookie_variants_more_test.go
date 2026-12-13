// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package dbsc

import "testing"

func TestVariantCookieOrdinaryCookiesOnNonSessionRoute(t *testing.T) {
	for _, mode := range []string{"enforce", "off"} {
		f := newFixture(t)
		g := dbscGateRequirement(t, f, mode, "dpop")
		for _, c := range []string{"prefs=a,b,c", "ga=GA1.2.3, other=1", `consent="x,y"`, "prefs=a,b; app=" + appCookie} {
			d := g.Check(home(c))
			t.Logf("%s %q: forward=%v %s %s", mode, c, d.Forward, d.Kind, d.Reason)
			if d.Reason == ReasonCookie {
				t.Errorf("%s %q: cookie comum com vírgula recusado como ambíguo", mode, c)
			}
		}
	}
}
