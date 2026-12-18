// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

// Negativas do gate em Problem Details (RFC 9457). Regras: BK-PD01, BK-PD02. Ameaças: ST-895, ST-896.

import (
	"encoding/json"
	"strings"
	"testing"
)

func newProblemFix(t *testing.T, format string) *cfFix {
	t.Helper()
	f := newCF(t, []string{"ES256"}, nil, cfRoute("api", "/api/**", "dpop"))
	raw := cfRaw(t, f, []string{"ES256"}, nil, []any{cfRoute("api", "/api/**", "dpop")})
	if format != "" {
		raw = strings.Replace(raw, `"routes":`, `"errors":{"format":"`+format+`"},"routes":`, 1)
	}
	cfg, err := ParseConfig(raw, f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.g.cfg.Store(cfg)
	return f
}

func TestProblemDetails(t *testing.T) {
	// padrão: corpo de sempre, sem content-type próprio (o adaptador põe application/json)
	f := newProblemFix(t, "")
	d := f.g.Check(f.req("/api/a", f.token("ES256", unbound, 600), false, false))
	if d.Body != `{"error":"invalid_token"}` || d.ResponseHeaders["content-type"] != "" {
		t.Fatalf("padrão mudou: %q %v", d.Body, d.ResponseHeaders)
	}

	f = newProblemFix(t, ErrorsProblem)
	d = f.g.Check(f.req("/api/a", f.token("ES256", unbound, 600), false, false))
	var m map[string]any
	if err := json.Unmarshal([]byte(d.Body), &m); err != nil {
		t.Fatal(err)
	}
	// BK-PD02: type, title e status do RFC 9457, e o mesmo "error" para quem já o lê (ST-895)
	if m["type"] != "about:blank" || m["title"] != "Unauthorized" || m["status"] != float64(d.Status) || m["error"] != "invalid_token" {
		t.Fatalf("corpo %s", d.Body)
	}
	if d.ResponseHeaders["content-type"] != "application/problem+json" || d.ResponseHeaders["www-authenticate"] == "" {
		t.Fatalf("cabeçalhos %v", d.ResponseHeaders)
	}
	// ST-896: o motivo interno não vaza na negativa
	if strings.Contains(d.Body, d.Reason) {
		t.Fatalf("motivo %q no corpo %s", d.Reason, d.Body)
	}
	if strings.Contains(d.Body, "detail") || strings.Contains(d.Body, "instance") {
		t.Fatalf("membro com dado do pedido: %s", d.Body)
	}
	// a passagem não muda
	if d := f.g.Check(f.req("/api/a", f.token("ES256", bindJKT, 600), true, false)); !d.Forward || d.Body != "" {
		t.Fatalf("passagem: %+v", d)
	}
}

func TestProblemDetailsConfig(t *testing.T) {
	f := newCF(t, []string{"ES256"}, nil, cfRoute("api", "/api/**", "dpop"))
	raw := cfRaw(t, f, []string{"ES256"}, nil, []any{cfRoute("api", "/api/**", "dpop")})
	bad := strings.Replace(raw, `"routes":`, `"errors":{"format":"xml"},"routes":`, 1)
	if _, err := ParseConfig(bad, f.now, nil); err == nil {
		t.Fatal("aceitou errors.format desconhecido")
	}
}
