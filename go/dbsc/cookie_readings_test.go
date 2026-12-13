// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package dbsc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/server"
)

func r3Gate(t *testing.T, f *fixture, mode, requirement, appName string) *gate.Gate {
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
		gate.Options{Modules: []gate.ProofModule{GateModule{Server: f.s, AppCookie: appName}}})
}

// F8. Valor do cookie de sessão percent-codificado: PHP ($_COOKIE) e Express (cookie-parser, decodeURIComponent)
// decodificam e leem a sessão vinculada; o gate faz LinkRef do valor cru, não acha vínculo e deixa passar.
func TestCookieReadingBoundSessionCookieValuePercentEncoded(t *testing.T) {
	enc := "%6C" + appCookie[1:] // "l" -> %6C
	for _, req := range []string{"dbsc", "dpop"} {
		for _, mode := range []string{"monitor", "off"} {
			f := newFixture(t)
			g := r3Gate(t, f, mode, req, "app")
			f.registerEC()
			if d := g.Check(home("app=" + appCookie)); d.Forward {
				t.Fatalf("%s/%s controle passou: %v", req, mode, d)
			}
			if d := g.Check(home("app=" + enc)); d.Forward {
				t.Errorf("%s/%s app=%s: sessão vinculada passou (%s %s)", req, mode, enc, d.Kind, d.Reason)
			}
		}
	}
}

// F9. PHP troca "." e " " (e "[" sem fechar) por "_" no nome do cookie: "laravel.session" é lido como
// $_COOKIE["laravel_session"]. O gate só compara caixa e percent-encoding do nome.
func TestCookieReadingBoundSessionCookieNamePHPMangling(t *testing.T) {
	for _, req := range []string{"dbsc", "dpop"} {
		for _, mode := range []string{"monitor", "off"} {
			f := newFixture(t)
			g := r3Gate(t, f, mode, req, "app_session")
			f.registerEC()
			if d := g.Check(home("app_session=" + appCookie)); d.Forward {
				t.Fatalf("%s/%s controle passou: %v", req, mode, d)
			}
			for _, name := range []string{"app.session", "app session", "app[session"} {
				if d := g.Check(home(name + "=" + appCookie)); d.Forward {
					t.Errorf("%s/%s %q: sessão vinculada passou (%s %s)", req, mode, name, d.Kind, d.Reason)
				}
			}
		}
	}
}
