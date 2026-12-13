// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"os"
	"path/filepath"
	"testing"
)

// Matriz de vínculo ao aparelho: spec/contract/gate-device-matrix-cases.json. O veredito esperado de cada caso
// vem do modelo formal (formal/Oracle.lean, `verdict` sobre `deviceRequest`); o gate tem de dar a mesma classe.
func TestGateDeviceMatrix(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "contract", "gate-device-matrix-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseBig(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	cases := root["cases"].([]any)
	if len(cases) < 200 {
		t.Fatalf("esperava ao menos 200 casos da matriz, li %d", len(cases))
	}
	for _, v := range cases {
		c := v.(map[string]any)
		id := c["id"].(string)
		t.Run(id, func(t *testing.T) {
			h, err := newHarness(t, c)
			if err != nil {
				t.Fatalf("configuração recusada: %v", err)
			}
			d := h.gate.Check(request(h, c["request"].(map[string]any)))
			got := "deny"
			switch {
			case d.Forward:
				got = "allow"
			case d.Status == 503:
				got = "unavailable"
			}
			want := c["expect"].(map[string]any)["verdict"].(string)
			if got != want {
				t.Errorf("modelo diz %s, gate diz %s (%s, status %d, motivo %s)", want, got, d.Kind, d.Status, d.Reason)
			}
		})
	}
}

// Matriz das rotas que não exigem aparelho (dpop, dbsc, dbsc-or-dpop): spec/contract/gate-token-route-matrix-cases.json.
// O veredito esperado vem do modelo formal (formal/Oracle.lean, `tokenRouteVerdict`). Existe porque
// uma regressão das rotas de sessão passou numa revisão anterior: nada ligava o modelo a essas rotas.
func TestGateTokenRouteMatrix(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "contract", "gate-token-route-matrix-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseBig(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	cases := root["cases"].([]any)
	if len(cases) < 200 {
		t.Fatalf("esperava ao menos 200 casos da matriz, li %d", len(cases))
	}
	for _, v := range cases {
		c := v.(map[string]any)
		id := c["id"].(string)
		t.Run(id, func(t *testing.T) {
			h, err := newHarness(t, c)
			if err != nil {
				t.Fatalf("configuração recusada: %v", err)
			}
			d := h.gate.Check(request(h, c["request"].(map[string]any)))
			got := "deny"
			switch {
			case d.Forward:
				got = "allow"
			case d.Status == 503:
				got = "unavailable"
			}
			want := c["expect"].(map[string]any)["verdict"].(string)
			if got != want {
				t.Errorf("modelo diz %s, gate diz %s (%s, status %d, motivo %s)", want, got, d.Kind, d.Status, d.Reason)
			}
		})
	}
}
