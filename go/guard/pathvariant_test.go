// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"strings"
	"testing"
)

// BK-G97, GT-27, ST-1369: outra grafia do mesmo caminho não escapa do contrato nem do patch da rota declarada.

func blockOrders(t *testing.T, c *ContractSet) *VirtualPatch {
	t.Helper()
	return patchOn(t, strings.Replace(strings.Replace(text(t, "patch-note-sqli.json"), denyMatchLine, `"action": "block_route",`, 1),
		`, "field": "/note"`, "", 1), c)
}

func TestPathVariantInPartialSetStillMeetsTheRoute(t *testing.T) {
	c := ordersPartial(t)
	for _, path := range []string{"/orders", "/orders/", "/Orders", "/ORDERS/", "/%6frders"} {
		r := post(path, validOrder)
		if d := New(&RecordingTelemetry{}).Evaluate(policy(c, blockOrders(t, c)), r); d.Action != Deny || d.Reason != "virtual_patch" {
			t.Errorf("%s: patch de rota: %v", path, d)
		}
		if r.Target() != path {
			t.Errorf("%s: alvo reescrito para %s", path, r.Target())
		}
		if d, _ := run(c, post(path, `{"sku":"ABC-1234","quantity":2,"x":1}`)); d.Action != Deny || d.Status != 400 {
			t.Errorf("%s: contrato: %v", path, d)
		}
	}
	for _, path := range []string{"/orders/", "/Orders"} {
		if d, tel := run(c, post(path, validOrder)); d.Action != Allow || hasEvent(tel, "unknown_route_seen") {
			t.Errorf("%s: pedido válido: %v", path, d)
		}
	}
}

// O caminho inteiro do produto: o gate recusa a barra dupla e a codificação desnecessária antes do guard.
func TestPathVariantThroughTheGate(t *testing.T) {
	c := ordersPartial(t)
	s := NewService(&RecordingTelemetry{}, nil)
	s.Install(policy(c, blockOrders(t, c)))
	g := guardGate(t, s)
	for path, reason := range map[string]string{
		"/orders": "guard.virtual_patch", "/orders/": "guard.virtual_patch", "/Orders": "guard.virtual_patch",
		"//orders": "route.PATH_AMBIGUOUS", "/orders//": "route.PATH_AMBIGUOUS",
		"/%6frders": "route.PATH_AMBIGUOUS", "/orders%2f": "route.PATH_AMBIGUOUS",
	} {
		q := order(validOrder, true)
		q.RawPath = path
		if d := g.Check(q); d.Forward || d.Reason != reason {
			t.Errorf("%s: %v", path, d)
		}
	}
	q := order(validOrder, true)
	q.RawPath = "/orders/a/b"
	if d := g.Check(q); !d.Forward {
		t.Error("caminho diferente recusado:", d)
	}
}

func TestDifferentPathIsNotAVariant(t *testing.T) {
	c := ordersPartial(t)
	for _, path := range []string{"/orders-old", "/order", "/orders/a/b", "/v1/orders"} {
		d := New(&RecordingTelemetry{}).Evaluate(policy(c, blockOrders(t, c)), post(path, validOrder))
		if d.Action != Allow {
			t.Errorf("%s: %v", path, d)
		}
	}
}

// Conjunto completo: a grafia não declarada continua 404; em observação, o patch em enforce ainda vale para ela.
func TestPathVariantInCompleteSet(t *testing.T) {
	if d, _ := run(orders(t, "enforce"), post("/orders/", validOrder)); d.Status != 404 || d.Reason != "unknown_route" {
		t.Fatal(d)
	}
	c := orders(t, "monitor")
	d := New(&RecordingTelemetry{}).Evaluate(policy(c, blockOrders(t, c)), post("/orders/", validOrder))
	if d.Action != Deny || d.Reason != "virtual_patch" {
		t.Fatal(d)
	}
	if d, tel := run(c, post("/orders/", validOrder)); d.Action != Allow || len(d.WouldDeny) != 1 || d.WouldDeny[0].Type != "unknown_route" || !hasEvent(tel, "would_deny") {
		t.Fatal(d)
	}
}

const twoSpellings = `{"format":"possessio-guard/1","application":"a","release":"1","contract_set":"partial","mode":"enforce","routes":[
{"method":"GET","path":"/Reports","query":{"a":{"type":"string","max_length":3}}},
{"method":"GET","path":"/reports","query":{"b":{"type":"string","max_length":3}}},
{"method":"GET","path":"/items/{id}","path_params":{"id":{"type":"string","max_length":8}}},
{"method":"GET","path":"/items/export","query":{"c":{"type":"string","max_length":3}}}]}`

// Duas rotas declaradas de propósito: a grafia exata escolhe a sua regra, e a que não é exata cai sempre na mesma.
func TestDeclaredSpellingsKeepTheirOwnRules(t *testing.T) {
	c := mustCompile(t, twoSpellings)
	for target, ok := range map[string]bool{
		"/Reports?a=x": true, "/Reports?b=x": false, "/reports?b=x": true, "/reports?a=x": false,
		// as duas são variantes de /REPORTS/: vale a primeira na ordem canônica das rotas (/Reports)
		"/REPORTS/?a=x": true, "/REPORTS/?b=x": false,
		// a rota literal é mais específica que o parâmetro, em qualquer grafia
		"/items/export?c=x": true, "/items/Export?c=x": true, "/items/export/?c=x": true,
		"/items/Ab12": true, "/items/Ab12/": true, "/items/Ab12?c=x": false, "/items/": true,
	} {
		for range 20 {
			if d, _ := run(c, NewRequest("GET", target)); (d.Action == Allow) != ok {
				t.Errorf("%s: %v", target, d)
				break
			}
		}
	}
	// a barra final não se declara: as duas formas seguem a mesma rota
	if _, err := CompileContracts([]byte(strings.Replace(twoSpellings, `"/reports"`, `"/reports/"`, 1))); err == nil {
		t.Fatal("rota com barra final compilou")
	}
}

// O valor do parâmetro de caminho é o que veio no pedido, com a caixa dele.
func TestPathVariantKeepsTheParameterValue(t *testing.T) {
	c := mustCompile(t, strings.Replace(twoSpellings, `{"type":"string","max_length":8}`, `{"type":"string","enum":["Ab12"]}`, 1))
	if d, _ := run(c, NewRequest("GET", "/ITEMS/Ab12/")); d.Action != Allow {
		t.Fatal(d)
	}
	if d, _ := run(c, NewRequest("GET", "/ITEMS/ab12/")); d.Action != Deny {
		t.Fatal(d)
	}
}
