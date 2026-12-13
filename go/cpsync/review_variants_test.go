// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"maps"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
)

// R1: o gate usa o id da rota como backend (aud do possessio-context e chave de plainHeaders) quando "backend"
// falta; o classificador trata "" como igual a "" e não vê a troca de destino.
func TestVariantImplicitBackendIsInvisible(t *testing.T) {
	old := &State{Policy: Policy{AntiDowngrade: true, Routes: []RouteSpec{
		{ID: "pix", Match: "/pix/**", Require: "dpop+device", Mode: "enforce"},
	}}}
	implicit := RouteSpec{ID: "legacy", Match: "/pix/admin/**", Require: "dpop+device", Mode: "enforce"}
	explicit := implicit
	explicit.Backend = "legacy"
	got, ind := classifyPolicyChange(old, &Bundle{Policy: Policy{AntiDowngrade: true, Routes: []RouteSpec{old.Policy.Routes[0], implicit}}})
	gotE, indE := classifyPolicyChange(old, &Bundle{Policy: Policy{AntiDowngrade: true, Routes: []RouteSpec{old.Policy.Routes[0], explicit}}})
	t.Logf("implicit backend: loosened=%v indeterminate=%v", got, ind)
	t.Logf("explicit backend: loosened=%v indeterminate=%v", gotE, indE)

	cfg := func(routes string) *gate.Config {
		text := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},
"defaultOrigin":"https://api.example.com","routes":[` + routes + `],
"plainHeaders":[{"backend":"legacy","owner":"ops","trust":"hop-mtls","probeShowsNoVerify":true,"operatorConfirmed":true,"setAt":"2027-01-10T00:00:00Z","expiresAt":"2027-02-01T00:00:00Z"}]}`
		c, err := gate.ParseConfig(text, time.Unix(1_800_000_000, 0), nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	before := cfg(`{"id":"pix","match":"/pix/**","require":"dpop+device"}`).RouteFor("/pix/admin/x", "POST")
	afterCfg := cfg(`{"id":"pix","match":"/pix/**","require":"dpop+device"},{"id":"legacy","match":"/pix/admin/**","require":"dpop+device"}`)
	after := afterCfg.RouteFor("/pix/admin/x", "POST")
	_, plain := afterCfg.PlainHeaders[after.Backend]
	t.Logf("gate backend before=%q after=%q plainHeadersAfter=%v", before.Backend, after.Backend, plain)
	if len(got) == 0 && before.Backend != after.Backend {
		t.Errorf("FINDING: destino (backend/aud) muda de %q para %q e o classificador devolve vazio (uma assinatura basta, até fora de paranoia); com backend explícito: %v", before.Backend, after.Backend, gotE)
	}
}

// R1b: rota nova fora de qualquer rota existente, sem backend: sai do backend "default" para o id escolhido.
func TestVariantImplicitBackendOverDefault(t *testing.T) {
	old := &State{Policy: Policy{AntiDowngrade: true}}
	n := RouteSpec{ID: "legacy", Match: "/reports/**", Require: "dpop", Mode: "enforce"}
	got, ind := classifyPolicyChange(old, &Bundle{Policy: Policy{AntiDowngrade: true, Routes: []RouteSpec{n}}})
	if len(got) == 0 && !ind {
		t.Errorf("FINDING: rota nova sem backend troca o backend default -> %q (aud e plainHeaders) sem afrouxamento", n.ID)
	}
}

func paranoiaPayload(f fixture, v int64, mut func(p map[string]any)) map[string]any {
	p := f.payload(v, f.now.Add(-time.Minute), f.now.Add(time.Hour))
	p["policy"].(map[string]any)["posture"] = map[string]any{"value": "paranoia", "owner": "soc",
		"reviewBy": f.now.Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	if mut != nil {
		mut(p)
	}
	return p
}

func paranoiaState(t *testing.T, f fixture) *State {
	d := Verify(signBundle(t, paranoiaPayload(f, 1, nil), f.control), f.initial, f.floor, f.now)
	if d.Kind != KindApply {
		t.Fatalf("entrar em paranoia com uma assinatura: %s %s", d.Kind, d.Reason)
	}
	return d.Bundle.State()
}

func TestVariantConsolePreviewSharesLogic(t *testing.T) {
	f := newFixture(t)
	pol := f.payload(1, f.now, f.now.Add(time.Hour))["policy"].(map[string]any)
	pol["routes"] = append(pol["routes"].([]any), map[string]any{"id": "legacy", "match": "/pix/admin/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"})
	got, err := PolicyChanges(f.initial, pol)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Errorf("FINDING: preview do console também diz que não precisa de segunda assinatura: %v", strings.Join(got, ";"))
	}
}

func TestVariantImplicitBackendVerifyNormalPosture(t *testing.T) {
	f := newFixture(t)
	p := f.payload(1, f.now.Add(-time.Minute), f.now.Add(time.Hour))
	pol := p["policy"].(map[string]any)
	pol["routes"] = append(pol["routes"].([]any), map[string]any{"id": "legacy", "match": "/pix/admin/**", "require": "dpop+device", "stepUp": []any{"passkey"}, "acr": "2"})
	d := Verify(signBundle(t, p, f.control), f.initial, f.floor, f.now)
	t.Logf("%s %s loosening=%v %v", d.Kind, d.Reason, d.Loosening, d.Loosened)
	if d.Kind == KindApply && !d.Loosening {
		t.Errorf("FINDING: Verify aplica com só control, postura normal, sem marcar afrouxamento")
	}
}

// R2: em paranoia, destino comprovadamente diferente passa com uma assinatura, destino "não comprovado" não.
func TestVariantParanoiaDestinationAsymmetry(t *testing.T) {
	f := newFixture(t)
	st := paranoiaState(t, f)
	setOrigin := func(p map[string]any) {
		rs := p["policy"].(map[string]any)["routes"].([]any)
		rs[1].(map[string]any)["origin"] = "https://attacker.example"
	}
	d := Verify(signBundle(t, paranoiaPayload(f, 2, setOrigin), f.control), st, f.floor, f.now)
	t.Logf("origin de rota existente trocada, só control: %s %s %v", d.Kind, d.Reason, d.Loosened)
	addNew := func(p map[string]any) {
		pol := p["policy"].(map[string]any)
		pol["routes"] = append(pol["routes"].([]any), map[string]any{"id": "rep", "match": "/reports/**", "require": "dpop+device", "origin": "https://api.example.com"})
	}
	d2 := Verify(signBundle(t, paranoiaPayload(f, 2, addNew), f.control), st, f.floor, f.now)
	t.Logf("rota nova com origin, só control: %s %s %v", d2.Kind, d2.Reason, d2.Loosened)
	if d.Kind == KindApply && d2.Kind == KindRefuse {
		t.Errorf("FINDING: em paranoia, redirecionar /accounts para outra origem aplica com uma assinatura; rota nova com origem talvez igual exige duas")
	}
}

// R3: em paranoia, chave JWKS nova (confiança nova de IdP) passa com uma assinatura; só trocar o kid de chave já confiada não.
func TestVariantParanoiaJWKSAsymmetry(t *testing.T) {
	f := newFixture(t)
	st := paranoiaState(t, f)
	addKey := func(p map[string]any) {
		k := pubJWK(newKey(t))
		k["kid"] = "attacker"
		ks := p["jwks"].(map[string]any)["keys"].([]any)
		p["jwks"].(map[string]any)["keys"] = append(ks, k)
	}
	d := Verify(signBundle(t, paranoiaPayload(f, 2, addKey), f.control), st, f.floor, f.now)
	renameKid := func(p map[string]any) {
		k := maps.Clone(p["jwks"].(map[string]any)["keys"].([]any)[0].(map[string]any))
		k["kid"] = "idp-1b"
		p["jwks"].(map[string]any)["keys"] = []any{k}
	}
	d2 := Verify(signBundle(t, paranoiaPayload(f, 2, renameKid), f.control), st, f.floor, f.now)
	t.Logf("add key: %s %s %v / rename kid: %s %s %v", d.Kind, d.Reason, d.Loosened, d2.Kind, d2.Reason, d2.Loosened)
	if d.Kind == KindApply && d2.Kind == KindRefuse {
		t.Errorf("FINDING: em paranoia, chave nova de IdP aplica com uma assinatura; renomear kid de chave já confiada exige duas")
	}
}

// R4: uma chave de control sozinha: entra em paranoia (aperto, 1 assinatura) e depois desliga a rota pix (1 assinatura).
func TestVariantParanoiaChainDisablesEnforcement(t *testing.T) {
	f := newFixture(t)
	st := paranoiaState(t, f)
	off := func(p map[string]any) {
		r := p["policy"].(map[string]any)["routes"].([]any)[0].(map[string]any)
		r["mode"], r["owner"] = "off", "x"
		r["setAt"] = f.now.UTC().Format(time.RFC3339)
		r["expiresAt"] = f.now.Add(29 * 24 * time.Hour).UTC().Format(time.RFC3339)
		r["require"] = "dbsc-or-dpop"
		delete(r, "stepUp")
		delete(r, "acr")
	}
	d := Verify(signBundle(t, paranoiaPayload(f, 2, off), f.control), st, f.floor, f.now)
	t.Logf("pix off em paranoia, só control: %s %s %v", d.Kind, d.Reason, d.Loosened)
	if d.Kind == KindApply {
		t.Errorf("FINDING (risco de desenho, pré-existente): normal->paranoia->pix off/dbsc-or-dpop com só a chave control, piso padrão")
	}
}
