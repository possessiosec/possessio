// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gatehost

import (
	"strings"
	"testing"
)

// As páginas do Possessio e os arquivos delas saem do gate pelo ext_authz, sem tocar a aplicação legada.
func TestPagesAndAssetsThroughTheGate(t *testing.T) {
	w := newWorld(t)
	b := w.browser()
	for path, ct := range map[string]string{"/.possessio/ui/ui.css": "text/css", "/.possessio/ui/ui.js": "text/javascript",
		"/.possessio/ui/theme.css": "text/css", "/.possessio/passkey.js": "text/javascript"} {
		r := b.do("GET", path, nil, "")
		if r.allowed || r.status != 200 || !strings.HasPrefix(r.header("content-type"), ct) || r.body == "" {
			t.Errorf("%s: allowed=%v %d %q", path, r.allowed, r.status, r.header("content-type"))
		}
	}
	r := b.do("GET", "/.possessio/onboard", map[string]string{"accept-language": "pt-BR"}, "")
	if r.allowed || r.status != 200 || !strings.Contains(r.body, "Protegido pelo Possessio") || !strings.Contains(r.body, "Example App") ||
		r.header("secure-session-registration") == "" {
		t.Fatalf("página inicial: %d %v %s", r.status, r.headers, r.body)
	}
	if w.app.count() != 0 {
		t.Fatalf("a aplicação recebeu %d pedidos", w.app.count())
	}
}

// Em paranoia, o login por um caminho não declarado é cruzado com a passkey antes de chegar à aplicação.
func TestUnknownLoginStoppedAtTheGateInParanoia(t *testing.T) {
	w := newWorld(t)
	w.paranoia()
	b := w.browser()
	r := b.do("POST", "/api/v2/auth", map[string]string{"sec-fetch-mode": "navigate"}, "email=alicemartins&password=pw")
	if r.allowed || (r.status != 303 && r.status != 403) {
		t.Fatalf("login achado passou: allowed=%v %d %s", r.allowed, r.status, r.body)
	}
	if w.app.count() != 0 {
		t.Fatalf("a aplicação recebeu %d pedidos", w.app.count())
	}
	pts := w.eng.AuthPoints()
	if len(pts) != 1 || pts[0].Path != "/api/v2/auth" || pts[0].LoginField != "email" {
		t.Fatalf("%+v", pts)
	}
}
