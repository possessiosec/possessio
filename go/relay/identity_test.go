// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"net/http"
	"slices"
	"testing"

	"possessiosec.com/possessio/go/server"
)

// RY-T12 (BK-RY15, ST-772): a borda tomada usa a marca válida da conta do atacante e escreve o usuário de outra pessoa
// no cabeçalho simples que a aplicação lê.
func TestIdentityHeadersMustMatchTheMark(t *testing.T) {
	mallory, dev := "mallory", "d-9"
	who := func(c *server.ContextClaims) { c.Sub, c.DeviceID = &mallory, &dev }
	for name, x := range map[string]struct {
		h    map[string]string
		pass bool
	}{
		"sem cabeçalhos":        {nil, true},
		"os da marca":           {map[string]string{"X-Possessio-User": "mallory", "X-Possessio-Device": "d-9", "X-Possessio-Mode": "enforce", "X-Possessio-Checks": "passed"}, true},
		"usuário trocado":       {map[string]string{"X-Possessio-User": "admin"}, false},
		"aparelho trocado":      {map[string]string{"X-Possessio-Device": "d-1"}, false},
		"modo trocado":          {map[string]string{"X-Possessio-Mode": "off"}, false},
		"checagens trocadas":    {map[string]string{"X-Possessio-Checks": "failed"}, false},
		"outra grafia":          {map[string]string{"X_Possessio_User": "admin"}, false},
		"as duas grafias":       {map[string]string{"X-Possessio-User": "mallory", "X_Possessio_User": "mallory"}, false},
		"usuário vazio":         {map[string]string{"X-Possessio-User": ""}, false},
		"outro cabeçalho segue": {map[string]string{"X-User": "admin"}, true},
	} {
		f := newFixture(t, Block)
		h := map[string]string{HeaderName: f.mark("GET", "/a", "", "", who)}
		for k, v := range x.h {
			h[k] = v
		}
		w := f.do("GET", "/a", "", h)
		if pass := w.Code == http.StatusOK; pass != x.pass || len(f.seen) == 1 != x.pass {
			t.Errorf("%s: status %d, %d pedidos na aplicação", name, w.Code, len(f.seen))
		}
		if !x.pass && !slices.Contains(f.reasons(), "refused:IDENTITY") {
			t.Errorf("%s: motivos %v", name, f.reasons())
		}
	}
	// marca sem sujeito não sustenta usuário nenhum, e o valor repetido também não passa
	f := newFixture(t, Block)
	if w := f.do("GET", "/a", "", map[string]string{HeaderName: f.mark("GET", "/a", "", "", nil), "X-Possessio-User": "admin"}); w.Code != http.StatusForbidden {
		t.Errorf("marca sem sujeito: %d", w.Code)
	}
	// em observe passa e fica registrado como recusa
	f = newFixture(t, Observe)
	if w := f.do("GET", "/a", "", map[string]string{HeaderName: f.mark("GET", "/a", "", "", who), "X-Possessio-User": "admin"}); w.Code != http.StatusOK || !slices.Contains(f.reasons(), "would-refuse:IDENTITY") {
		t.Errorf("observe: %d %v", w.Code, f.reasons())
	}
}
