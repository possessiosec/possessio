// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package dbsc

import "testing"

// Sessão DBSC vinculada com o cookie da aplicação em grafia diferente (caixa, percent-encoding).
func TestVariantBoundSessionCookieOddSpelling(t *testing.T) {
	for _, req := range []string{"dbsc", "dbsc-or-dpop"} {
		for _, mode := range []string{"monitor", "off"} {
			f := newFixture(t)
			g := dbscGateRequirement(t, f, mode, req)
			f.registerEC()
			if d := g.Check(home("app=" + appCookie)); d.Forward {
				t.Fatalf("controle falhou: %v", d)
			}
			for _, c := range []string{"APP=" + appCookie, "App=" + appCookie, "ap%70=" + appCookie, "app=" + appCookie + ","} {
				r := home(c)
				if req == "dbsc-or-dpop" {
					r.Headers["dpop"] = []string{"synthetic"}
				}
				d := g.Check(r)
				t.Logf("%s/%s %q: forward=%v kind=%s reason=%s", req, mode, c, d.Forward, d.Kind, d.Reason)
				if d.Forward {
					t.Errorf("%s/%s %q: sessão vinculada passou", req, mode, c)
				}
			}
		}
	}
}

// Sessão DBSC vinculada numa rota que não é DBSC (dpop / bearer) em monitor/off: o módulo não é consultado.
func TestVariantBoundSessionOnNonDbscRoute(t *testing.T) {
	for _, req := range []string{"dpop", "dpop+device"} {
		for _, mode := range []string{"monitor", "off"} {
			f := newFixture(t)
			g := dbscGateRequirement(t, f, mode, req)
			f.registerEC()
			d := g.Check(home("app=" + appCookie))
			t.Logf("%s/%s: forward=%v kind=%s reason=%s", req, mode, d.Forward, d.Kind, d.Reason)
			if d.Forward {
				t.Errorf("%s/%s: sessão DBSC vinculada passou sem prova", req, mode)
			}
		}
	}
}

func TestVariantAmbiguousSessionCookieOnDpopRoute(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := newFixture(t)
		g := dbscGateRequirement(t, f, mode, "dpop")
		f.registerEC()
		d := g.Check(home("app=outro; app=" + appCookie))
		t.Logf("%s: forward=%v kind=%s reason=%s", mode, d.Forward, d.Kind, d.Reason)
		if d.Forward {
			t.Errorf("%s: cookie de sessão repetido passou na rota dpop", mode)
		}
	}
}
