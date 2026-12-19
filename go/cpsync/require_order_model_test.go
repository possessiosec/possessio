// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"sort"
	"testing"

	"possessiosec.com/possessio/go/internal/formalobs"
)

// Ligação da ordem de força do require com o modelo formal (formal/PossessioFormal/Suite/RequireOrder.lean,
// stronger). Os 49 pares de valores que o esquema aceita, o novo e o antigo: o teste grava o que stronger disse e
// o oráculo do modelo responde sobre os mesmos pares. No modelo, "ao menos tão forte" é o mesmo que "nada do que a
// rota nova aceita a antiga recusava" (stronger_eq_includes).
func TestRequireOrderFormalModel(t *testing.T) {
	var vals []string
	for v := range requires {
		vals = append(vals, v)
	}
	sort.Strings(vals)
	var lines []formalobs.Line
	for _, n := range vals {
		for _, o := range vals {
			kind := "needs-second-signature"
			if stronger(n, o) {
				kind = "at-least-as-strong"
			}
			lines = append(lines, formalobs.Line{ID: n + "<-" + o, Obs: map[string]any{"new": n, "old": o}, Code: map[string]any{"kind": kind, "reason": ""}})
		}
	}
	formalobs.Check(t, 2, "require-order-observations.json", "go/cpsync/require_order_model_test.go (TestRequireOrderFormalModel)", lines, 49)
}

// Trocar dbsc-or-dpop por um require que aceita só o certificado afrouxa: pede a segunda assinatura.
func TestCertOnlyFromSessionOrDpopLoosens(t *testing.T) {
	for _, n := range []string{"mtls", "dpop-or-mtls"} {
		if stronger(n, "dbsc-or-dpop") {
			t.Errorf("%s no lugar de dbsc-or-dpop foi dado como ao menos tão forte", n)
		}
	}
	for _, n := range []string{"dbsc", "dpop", "dpop+device", "dpop+device+mtls", "dbsc-or-dpop"} {
		if !stronger(n, "dbsc-or-dpop") {
			t.Errorf("%s no lugar de dbsc-or-dpop devia ser ao menos tão forte", n)
		}
	}
}
