// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

var reloadNow = time.Unix(1_800_000_000, 0)

// bindingSecret é um segredo de teste montado em execução (nada que pareça credencial no código).
var bindingSecret = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("0123456789abcdef", 2)))

func reloadConfig(t *testing.T, issuer, routes, extra string) *Config {
	t.Helper()
	cfg, err := ParseConfig(`{"gate":{"issuer":"`+issuer+`","assertionLifetimeSeconds":30},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"callers":[{"id":"edge-envoy","edge":true}],"defaultOrigin":"https://api.example.com","routes":`+routes+extra+`}`, reloadNow, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A recarga do arquivo troca a configuração inteira em execução, sem reiniciar (BK-X6, ST-572).
func TestReloadSwapsWholeConfigWithoutRestart(t *testing.T) {
	g := behaviorGate(t, monitorRoute, nil, Options{})
	if d := g.Check(plainBearer()); d.Mode != "monitor" || !d.Forward {
		t.Fatalf("antes: %+v", d)
	}
	base := g.base
	next := reloadConfig(t, "https://gate2.internal.example.com", `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop"}]`, "")
	if err := g.Reload(next); err != nil {
		t.Fatal(err)
	}
	d := g.Check(plainBearer())
	if d.Mode != "enforce" || d.Forward || d.Reason != "proof.MISSING" {
		t.Fatalf("depois: %+v", d)
	}
	cur := g.Config()
	if cur.Hash != next.Hash || cur.eng == nil || cur.eng.signer.Issuer != "https://gate2.internal.example.com" {
		t.Fatalf("motores não acompanharam a configuração: %+v", cur.eng)
	}
	if cur.eng.jwks != base.jwks {
		t.Fatal("o JWKS do IdP não mudou de fonte e o resolvedor foi refeito")
	}
	if next.eng != nil {
		t.Fatal("Reload alterou a configuração recebida")
	}
	// o sync continua aplicando por cima da recarga, com os mesmos motores
	if err := g.ApplyPolicy(routesJSON(t, monitorRoute), "bundle-1", reloadNow); err != nil || g.Config().eng != cur.eng {
		t.Fatal("ApplyPolicy depois da recarga", err)
	}
}

func TestReloadNewJwksSourceGetsNewResolver(t *testing.T) {
	g := behaviorGate(t, monitorRoute, nil, Options{})
	next, err := ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},
"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[{"kty":"EC","kid":"k2"}]}},
"defaultOrigin":"https://api.example.com","routes":[]}`, reloadNow, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Reload(next); err != nil {
		t.Fatal(err)
	}
	if g.Config().eng.jwks == g.base.jwks {
		t.Fatal("fonte nova do JWKS reaproveitou o resolvedor antigo")
	}
}

func TestReloadRefusedKeepsCurrent(t *testing.T) {
	g := behaviorGate(t, monitorRoute, nil, Options{})
	cur := g.Config()
	cases := map[string]*Config{
		"config.MODULE_MISSING":   reloadConfig(t, "https://gate.internal.example.com", `[{"id":"a","match":"/x/**","require":"dpop"}]`, ""),
		"config.RESTART_REQUIRED": reloadConfig(t, "https://gate.internal.example.com", monitorRoute, `,"challenge":{"when":"always"}`),
	}
	// a rota dbsc só passa no ParseConfig com o módulo declarado; o gate não tem o módulo registrado
	dbsc, err := ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[{"id":"a","match":"/x/**","require":"dbsc"}]}`, reloadNow, map[string]bool{"dbsc": true})
	if err != nil {
		t.Fatal(err)
	}
	cases["config.MODULE_MISSING"] = dbsc
	for want, next := range cases {
		err := g.Reload(next)
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Fatalf("%s: %v", want, err)
		}
		if g.Config() != cur {
			t.Fatalf("%s: configuração trocada mesmo recusada", want)
		}
	}
}

func TestModeChangesAndAlarms(t *testing.T) {
	before := reloadConfig(t, "https://gate.internal.example.com", `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop"},
{"id":"old","match":"/old/**","require":"dpop","mode":"monitor","owner":"t","setAt":"2026-12-28T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z"}]`, "")
	after := reloadConfig(t, "https://gate.internal.example.com", `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop","mode":"monitor",
"owner":"team","setAt":"2026-12-28T00:00:00Z","expiresAt":"2027-01-20T00:00:00Z","changedBy":"maint@example.com"},{"id":"new","match":"/new/**"}]`, "")
	got := ModeChanges(before, after, reloadNow)
	if len(got) != 3 || got[0].Route != "accounts" || got[0].From != "enforce" || got[0].To != "monitor" || got[0].ChangedBy != "maint@example.com" ||
		got[0].Owner != "team" || got[0].ExpiresAt.IsZero() || got[1].Route != "new" || got[1].From != "absent" || got[1].To != "enforce" ||
		got[2].Route != "old" || got[2].From != "monitor" || got[2].To != "absent" {
		t.Fatalf("%+v", got)
	}
	if len(ModeChanges(after, after, reloadNow)) != 0 {
		t.Fatal("sem mudança gerou auditoria")
	}
	exp := time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC)
	for at, want := range map[time.Time]string{exp.Add(-8 * 24 * time.Hour): "", exp.Add(-3 * 24 * time.Hour): "expires-7d", exp.Add(-time.Hour): "expires-1d", exp: ""} {
		if a := after.ModeAlarms(at)["accounts"]; a != want {
			t.Fatalf("%s: %q, esperava %q", at, a, want)
		}
	}
}

func TestDeviceBindingKeysParse(t *testing.T) {
	ok := reloadConfig(t, "https://gate.internal.example.com", `[]`, `,"deviceBindingKeys":[{"kid":"k1","secret":"`+bindingSecret+`"}]`)
	if string(ok.DeviceBindingKeys["k1"]) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("%q", ok.DeviceBindingKeys["k1"])
	}
	for _, bad := range []string{
		`[{"kid":"k1","secret":"c2hvcnQ"}]`, // menos de 32 bytes
		`[{"kid":"k1","secret":"@@@@"}]`,    // não é base64url
		`[{"secret":"` + bindingSecret + `"}]`,
		`[{"kid":"k1","secret":"` + bindingSecret + `"},{"kid":"k1","secret":"` + bindingSecret + `"}]`,
		`["x"]`,
	} {
		_, err := ParseConfig(`{"gate":{"issuer":"https://gate.internal.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[],"deviceBindingKeys":`+bad+`}`, reloadNow, nil)
		if err == nil || !strings.HasPrefix(err.Error(), "config.MALFORMED") {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}

func TestReloadFlowOffAppliesButTurningOnNeedsRestart(t *testing.T) {
	g := flowGate(t, flowConfig(t, monitorFlow), flowModel(t), nil)
	off := flowConfig(t, "")
	if err := g.Reload(off); err != nil {
		t.Fatal(err)
	}
	if d := g.Check(flowReq("/perfil/trocar?new=abc&confirm=abc")); !d.Forward || d.Flow != nil {
		t.Fatalf("depois da recarga para off: %+v", d.Flow)
	}
	if err := g.Reload(flowConfig(t, monitorFlow)); err == nil || !strings.HasPrefix(err.Error(), "config.RESTART_REQUIRED") {
		t.Fatal("religar o monitor sem reiniciar", err)
	}
}
