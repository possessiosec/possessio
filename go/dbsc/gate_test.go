// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package dbsc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

// Rota require=dbsc no gate com o módulo real: sem sessão, sessão vinculada sem cookie curto (desafio de
// refresh), cookie curto válido e revogação; em monitor a sessão vinculada não perde a prova (BK-X3).

func dbscGate(t *testing.T, f *fixture, mode string) *gate.Gate {
	t.Helper()
	return dbscGateRequirement(t, f, mode, "dbsc")
}

func dbscGateRequirement(t *testing.T, f *fixture, mode, requirement string) *gate.Gate {
	t.Helper()
	extra := ""
	if mode == "monitor" || mode == "off" {
		extra = `,"mode":"` + mode + `","owner":"team","setAt":"2026-11-20T00:00:00Z","expiresAt":"2026-12-10T00:00:00Z","changedBy":"x"`
	}
	cfg, err := gate.ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},"defaultOrigin":"https://app.example.com",
"routes":[{"id":"web","match":"/app/**","require":"`+requirement+`"`+extra+`}]}`, f.now, map[string]bool{"dbsc": true})
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clock := func() time.Time { return f.now }
	return gate.NewWith(cfg, clock, server.NewMemoryReplayCache(clock), &gate.MemoryRegistry{}, server.AssertionKey{Kid: "g", Priv: k},
		gate.Options{Modules: []gate.ProofModule{GateModule{Server: f.s, AppCookie: "app"}}})
}

func home(cookie string) *gate.CheckRequest {
	h := map[string][]string{}
	if cookie != "" {
		h["cookie"] = []string{cookie}
	}
	return &gate.CheckRequest{RequestID: "r", Method: "GET", RawPath: "/app/home", Headers: h}
}

func TestGateRouteWithTheRealDbscModule(t *testing.T) {
	f := newFixture(t)
	g := dbscGate(t, f, "enforce")
	if d := g.Check(home("app=" + appCookie)); d.Forward || d.Reason != ReasonNoSession || d.Status != 401 {
		t.Fatal("sem sessão:", d)
	}
	r := f.registerEC()
	d := g.Check(home("app=" + appCookie))
	if d.Forward || d.Kind != "challenge" || d.Reason != ReasonRefreshRequired || !strings.Contains(d.ResponseHeaders["secure-session-challenge"], r.Session.ID) {
		t.Fatal("cookie longo sozinho:", d)
	}
	d = g.Check(home("app=" + appCookie + "; " + r.Cookie.Name + "=" + r.Cookie.Value))
	if !d.Forward || d.Set["possessio-context"] == "" {
		t.Fatal("cookie curto válido:", d)
	}
	if d := g.Check(home("app=" + appCookie + "; app=outro; " + r.Cookie.Name + "=" + r.Cookie.Value)); d.Forward || d.Reason != ReasonCookie {
		t.Fatal("cookie repetido:", d)
	}
	if err := f.s.Revoke(r.Session.ID, Logout); err != nil {
		t.Fatal(err)
	}
	if d := g.Check(home("app=" + appCookie + "; " + r.Cookie.Name + "=" + r.Cookie.Value)); d.Forward || d.Reason != ReasonRevoked {
		t.Fatal("revogada:", d)
	}
}

func TestBoundDbscSessionCannotBeDowngradedByMonitor(t *testing.T) { // BK-X3
	f := newFixture(t)
	g := dbscGate(t, f, "monitor")
	if d := g.Check(home("app=nunca-vinculado")); !d.Forward || d.Kind != "monitor-allow" {
		t.Fatal("sem vínculo, monitor registra e passa:", d)
	}
	f.registerEC()
	if d := g.Check(home("app=" + appCookie)); d.Forward {
		t.Fatal("sessão vinculada passou sem cookie curto em monitor:", d)
	}
	// cookie da aplicação repetido: o gate não sabe qual o backend lê, e um deles é de sessão vinculada
	for _, c := range []string{"app=outro; app=" + appCookie, "app=" + appCookie + "; app=outro", "app=\"" + appCookie + "\"; app=outro"} {
		if d := g.Check(home(c)); d.Forward {
			t.Fatalf("sessão vinculada passou em monitor com o cookie repetido (%s): %v", c, d)
		}
	}
	// mais valores do que o módulo olha, com o da sessão vinculada por último: não dá para dizer que não há vínculo
	many := ""
	for i := 0; i < 9; i++ {
		many += "app=enfeite" + string(rune('a'+i)) + "; "
	}
	if d := g.Check(home(many + "app=" + appCookie)); d.Forward {
		t.Fatal("sessão vinculada passou em monitor depois de nove cookies de enfeite:", d)
	}
	if d := g.Check(home("app=outro; app=mais-um")); d.Forward || d.Reason != ReasonCookie {
		t.Fatal("cookie repetido não depende de sessão vinculada:", d)
	}
}

func TestMalformedSessionCookieIsNotAbsenceInAnyMode(t *testing.T) {
	for _, requirement := range []string{"dbsc", "dbsc-or-dpop"} {
		for _, mode := range []string{"enforce", "monitor", "off"} {
			t.Run(requirement+"/"+mode, func(t *testing.T) {
				g := dbscGateRequirement(t, newFixture(t), mode, requirement)
				for _, header := range []string{"app", "app=one; app=two"} {
					req := home(header)
					if requirement == "dbsc-or-dpop" {
						req.Headers["dpop"] = []string{"synthetic"}
					}
					d := g.Check(req)
					if d.Forward || d.Status != 401 || d.Mode != mode || d.Reason != ReasonCookie {
						t.Fatalf("mode=%s: %+v", mode, d)
					}
				}
			})
		}
	}
}
