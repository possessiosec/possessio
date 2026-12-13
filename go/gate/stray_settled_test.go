// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"strings"
	"testing"
)

// Cenário T15 da bateria de transição: numa rota só de DPoP, o pedido do atacante traz a própria credencial
// DPoP válida (cumpre a rota) e, num cookie que o backend lê, o token simples de outro usuário. Se esse outro
// usuário tem aparelho cadastrado, o pedido precisa contar como vinculado a ele, em todo modo: o backend pode
// agir como ele sem nenhuma prova de posse.
func TestStraySubjectOnSettledDpopRoute(t *testing.T) {
	victimDevice := map[string]any{"deviceId": "dev-victim", "subject": "victim-1",
		"registeredJkts": []any{"victim-jkt-0000000000000000000000000000000000"}, "certificateX5t": nil, "active": true}
	for _, mode := range []string{"enforce", "monitor", "off"} {
		for _, withDevice := range []bool{true, false} {
			c, r := caseByID(t, "htu-query-ignored")
			mon, _ := caseByID(t, "monitor-device-unknown")
			route := c["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)
			for _, k := range []string{"mode", "owner", "setAt", "expiresAt", "changedBy"} {
				route[k] = mon["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)[k]
			}
			route["mode"] = mode
			if withDevice {
				c["fixture"].(map[string]any)["devices"] = []any{victimDevice}
			}
			h, err := newHarness(t, c)
			if err != nil {
				t.Fatal(err)
			}
			if d := h.gate.Check(request(h, r)); !d.Forward {
				t.Fatalf("%s controle recusado: %s %s", mode, d.Kind, d.Reason)
			}
			// harness novo: a mesma prova no segundo pedido seria repetição
			if h, err = newHarness(t, c); err != nil {
				t.Fatal(err)
			}
			r["headers"].(map[string]any)["cookie"] = []any{"session=" + unsignedJWT(`{"sub":"victim-1"}`)}
			d := h.gate.Check(request(h, r))
			t.Logf("modo=%s vítima com aparelho=%v: forward=%v %s %s", mode, withDevice, d.Forward, d.Kind, d.Reason)
			if d.Forward {
				t.Errorf("%s: token simples de outro usuário, num cookie, passou junto com o DPoP válido de outro", mode)
			}
		}
	}
}

// Controle: o token do próprio usuário (mesmo sub) num cookie, junto do DPoP válido, continua passando.
func TestStrayOwnSubjectOnDpopRoutePasses(t *testing.T) {
	for _, mode := range []string{"enforce", "monitor", "off"} {
		c, r := caseByID(t, "htu-query-ignored")
		mon, _ := caseByID(t, "monitor-device-unknown")
		route := c["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)
		for _, k := range []string{"mode", "owner", "setAt", "expiresAt", "changedBy"} {
			route[k] = mon["config"].(map[string]any)["routes"].([]any)[0].(map[string]any)[k]
		}
		route["mode"] = mode
		h, err := newHarness(t, c)
		if err != nil {
			t.Fatal(err)
		}
		own := unverifiedSub(strings.SplitN(header(r, "authorization"), " ", 2)[1])
		if own == "" {
			t.Fatal("token do caso sem sub")
		}
		r["headers"].(map[string]any)["cookie"] = []any{"id=" + unsignedJWT(`{"sub":"`+own+`"}`)}
		if d := h.gate.Check(request(h, r)); !d.Forward {
			t.Errorf("%s: token do próprio usuário no cookie recusado: %s %s", mode, d.Kind, d.Reason)
		}
	}
}
