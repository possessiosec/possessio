// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"fmt"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/internal/formalobs"
	"possessiosec.com/possessio/go/internal/seeded"
)

// Ligação do guard com o modelo formal (formal/PossessioFormal/Suite/Guard.lean, allowed).
//
// O conjunto de contratos de pedidos, com o modo da aplicação e o da rota variando, conjuntos de patches virtuais
// (recusa por padrão no campo, aperto de tamanho, bloqueio da rota, cada um em enforce, monitor ou aposentado) e
// pedidos que passam, que ferem o contrato, que casam com os patches, com corpo ilegível ou só com cabeçalhos. Só
// entram pedidos sem ambiguidade de alvo e cabeçalhos e que casam uma rota: o resto o modelo não cobre (as recusas
// de forma do guard são testadas em ambiguity_test.go). As peças, em separado: o contrato da rota (check), a
// leitura do corpo para os patches (bodyForPatches) e, para cada patch, appliesTo, readsBody e hits. O teste grava
// junto se Evaluate deixou o pedido seguir.

func TestGuardFormalModel(t *testing.T) {
	mk := func(appMode, routeMode Mode) *ContractSet {
		c := orders(t, "enforce")
		c.Mode = appMode
		for _, r := range c.Routes {
			r.Mode = routeMode
		}
		return c
	}
	base := mk(Enforce, Enforce)
	block := strings.Replace(strings.Replace(text(t, "patch-note-sqli.json"), denyMatchLine, `"action": "block_route",`, 1), `, "field": "/note"`, "", 1)
	block = strings.Replace(block, `"VP-0001"`, `"VP-0003"`, 1)
	tight := strings.Replace(tightenPatch(t, `{"max_length": 10}`), `"VP-0001"`, `"VP-0002"`, 1)
	patchJSON := []string{text(t, "patch-note-sqli.json"), tight, block}
	requests := []struct {
		name string
		r    func() *Request
	}{
		{"valido", func() *Request { return postOrder(validOrder) }},
		{"ataque", func() *Request { return post("/orders", attack) }},
		{"nota-longa", func() *Request {
			return post("/orders", `{"sku":"ABC-1234","quantity":1,"note":"`+strings.Repeat("a", 11)+`"}`)
		}},
		{"nota-curta", func() *Request { return post("/orders", `{"sku":"ABC-1234","quantity":1,"note":"curta"}`) }},
		{"campo-extra", func() *Request { return post("/orders", `{"sku":"ABC-1234","quantity":1,"x":1}`) }},
		{"quantidade", func() *Request { return post("/orders", `{"sku":"ABC-1234","quantity":1000}`) }},
		{"chave-repetida", func() *Request {
			return post("/orders", `{"sku":"ABC-1234","quantity":1,"note":"ok","note":"x' OR 1=1 --"}`)
		}},
		{"nao-json", func() *Request { return post("/orders", `{"sku":`) }},
		{"query-extra", func() *Request { return post("/orders?x=1", attack) }},
		{"so-cabecalhos", func() *Request {
			return NewRequest("POST", "/orders").Header("Content-Type", "application/json").Header("Content-Length", "52").HeadersOnly()
		}},
		{"so-cabecalhos-vazio", func() *Request {
			return NewRequest("POST", "/orders").Header("Content-Type", "application/json").Header("Content-Length", "0").HeadersOnly()
		}},
		{"get-valido", func() *Request {
			return NewRequest("GET", "/orders/123e4567-e89b-12d3-a456-426614174000?fields=full")
		}},
		{"get-id-ruim", func() *Request { return NewRequest("GET", "/orders/nao-e-uuid") }},
		{"login", func() *Request {
			return NewRequest("POST", "/login").Header("Content-Type", "application/x-www-form-urlencoded").BodyString("user=ana")
		}},
	}
	modes := []Mode{Off, Monitor, Enforce}
	rng := seeded.New(20261209)
	var lines []formalobs.Line
	for i := 0; i < 1500; i++ {
		am, rm := modes[rng.IntN(3)], modes[rng.IntN(3)]
		c := mk(am, rm)
		var ps []*VirtualPatch
		for _, js := range patchJSON {
			switch rng.IntN(4) {
			case 0:
				continue
			case 1:
				ps = append(ps, patchOn(t, js, base).WithMode(Monitor, false))
			case 2:
				ps = append(ps, patchOn(t, js, base).WithMode(Enforce, true))
			default:
				ps = append(ps, patchOn(t, js, base).WithMode(Enforce, false))
			}
		}
		rq := requests[rng.IntN(len(requests))]
		pol := &Policy{Contracts: c, Patches: ps}
		// As peças, cada uma num avaliador novo.
		r := rq.r()
		tg, err := parseTarget(r.target)
		if err != nil {
			t.Fatal(err)
		}
		probe := &eval{g: New(&RecordingTelemetry{}), policy: pol, set: c, r: r, pathValues: map[string]string{}, bodyReadable: true}
		if probe.headers() != nil {
			t.Fatalf("%s: cabeçalhos ambíguos", rq.name)
		}
		route, _ := c.match(r.method, tg.raw)
		if route == nil {
			t.Fatalf("%s: sem rota", rq.name)
		}
		ce := &eval{g: probe.g, policy: pol, set: c, r: r, route: route, pathValues: map[string]string{}, bodyReadable: true}
		contractOk := ce.check(tg) == nil
		be := &eval{g: probe.g, policy: pol, set: c, r: r, route: route, pathValues: map[string]string{}, bodyReadable: true}
		be.pathValuesOnly(tg)
		bodyOk := be.bodyForPatches()
		patches := []map[string]any{}
		for _, p := range ps {
			patches = append(patches, map[string]any{"mode": modeName(p.Mode), "retired": p.Retired, "applies": p.appliesTo(c, route),
				"readsBody": p.readsBody(), "hits": p.hits(be.jsonBody, be.hasJSON, be.formPairs, be.hasForm, tg.query, be.pathValues)})
		}
		d := New(&RecordingTelemetry{}).Evaluate(pol, rq.r())
		kind := "deny"
		if d.Forwards() {
			kind = "allow"
		}
		lines = append(lines, formalobs.Line{ID: fmt.Sprintf("guard-%04d-%s", i, rq.name), Obs: map[string]any{
			"appMode": modeName(am), "routeMode": modeName(rm), "contractOk": contractOk, "bodyOk": bodyOk, "patches": patches,
		}, Code: map[string]any{"kind": kind}})
	}
	formalobs.Check(t, 2, "guard-observations.json", "go/guard/formal_model_test.go (TestGuardFormalModel)", lines, 1000)
}

func modeName(m Mode) string { return [...]string{"off", "monitor", "enforce"}[m] }
