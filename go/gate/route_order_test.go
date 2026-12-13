// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate_test

import (
	"possessiosec.com/possessio/go/internal/seeded"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
)

// A ordem das rotas no arquivo não pode decidir qual regra vale: o sincronizador compara rotas pelo id e
// ignora a ordem, então reordenar passa com uma assinatura. Esta prova confere que o gate escolhe a mesma
// rota para qualquer ordem válida do mesmo conjunto.
func TestRouteChoiceIgnoresFileOrder(t *testing.T) {
	matches := []string{"/**", "/pix/**", "/PIX/**", "/pix/", "/pix", "/pix/a/**", "/pix/a", "/pix/ab/**", "/pix//**", "/pix/a/b", "/x/**"}
	methods := []string{``, `"methods":["GET"],`, `"methods":["POST"],`, `"methods":["GET","POST"],`}
	requires := []string{"dpop", "dpop+device"}
	paths := []string{"/", "/pix", "/pix/", "/PIX/a", "/pix/a", "/pix/a/", "/pix/a/b", "/pix/ab", "/pix/ab/c", "/x", "/x/y", "/other"}
	now := time.Unix(1_800_000_000, 0)
	parse := func(routes []string) (*gate.Config, error) {
		text := `{"gate":{"issuer":"https://gate.example.com"},"token":{"issuer":"https://idp.example.com","audience":"api","jwks":{"keys":[]}},` +
			`"defaultOrigin":"https://api.example.com","routes":[` + strings.Join(routes, ",") + `]}`
		return gate.ParseConfig(text, now, nil)
	}
	rng := seeded.New(7) // sorteio reproduzível de casos de teste
	valid := 0
	for i := 0; i < 4000; i++ {
		n := 2 + rng.IntN(4)
		var routes []string
		for j := 0; j < n; j++ {
			routes = append(routes, `{"id":"r`+string(rune('a'+j))+`",`+methods[rng.IntN(len(methods))]+
				`"match":"`+matches[rng.IntN(len(matches))]+`","require":"`+requires[rng.IntN(len(requires))]+`"}`)
		}
		base, err := parse(routes)
		if err != nil {
			continue // conjunto recusado na carga: nenhuma ordem dele chega ao gate
		}
		valid++
		for k := 0; k < 6; k++ {
			perm := append([]string(nil), routes...)
			rng.Shuffle(len(perm), func(a, b int) { perm[a], perm[b] = perm[b], perm[a] })
			other, err := parse(perm)
			if err != nil {
				t.Fatalf("mesmo conjunto aceito numa ordem e recusado em outra: %v\n%v", err, perm)
			}
			for _, p := range paths {
				for _, m := range []string{"GET", "POST", "DELETE"} {
					if a, b := base.RouteFor(p, m).ID, other.RouteFor(p, m).ID; a != b {
						t.Fatalf("ordem decide a rota: %s %s -> %s numa ordem, %s na outra\n%v\n%v", m, p, a, b, routes, perm)
					}
				}
			}
		}
	}
	if valid < 500 {
		t.Fatalf("poucos conjuntos válidos (%d): o gerador não exercita o teste", valid)
	}
	t.Logf("%d conjuntos válidos, 6 ordens cada", valid)
}
