// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"fmt"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/internal/formalobs"
	"possessiosec.com/possessio/go/internal/seeded"
	"possessiosec.com/possessio/go/server"
)

// Ligação do verificador da cadeia com o modelo formal (formal/PossessioFormal/Suite/AuditChain.lean, verify).
//
// Trilhas escritas como o escritor escreve (render, Hash) e depois adulteradas: corpo trocado com e sem refazer o
// hash, linha apagada, linha repetida, duas linhas trocadas de lugar, hash trocado, prev do corpo forjado com o hash do elo verdadeiro, linha sem o hash no fim,
// trilha refeita a partir de um ponto (refazer sem a chave do checkpoint passa na cadeia; quem pega é o
// checkpoint), trilha cortada e gênese errada. As peças de cada linha, em separado: se ela se separa em corpo e
// hash, o prev escrito no fim do corpo e o hash de (prev, corpo). O teste grava o número da primeira linha
// quebrada que VerifyChain devolve (0 = a cadeia confere).

func TestAuditChainFormalModel(t *testing.T) {
	rnd := seeded.New(20261209)
	const genesis = "possessio-audit/1:formal"
	mk := func(n int, from string, seq0 uint64) []string {
		var out []string
		prev := from
		for i := 0; i < n; i++ {
			seq0++
			body, err := render(seq0, "2026-12-09T00:00:00Z", "gate.decision", []Field{{"n", rnd.IntN(1000)}}, prev)
			if err != nil {
				t.Fatal(err)
			}
			h := Hash(prev, body)
			out = append(out, body+`,"hash":`+server.Quote(h)+"}")
			prev = h
		}
		return out
	}
	tampers := []string{"nada", "corpo", "corpo-rehash", "apaga", "repete", "troca", "hash", "sem-hash", "prev-forjado", "refeita", "corta", "genese"}
	var lines []formalobs.Line
	for n := 0; n < 1200; n++ {
		ls := mk(1+rnd.IntN(8), genesis, 0)
		g := genesis
		tp := tampers[n%len(tampers)]
		i := rnd.IntN(len(ls))
		switch tp {
		case "corpo":
			ls[i] = strings.Replace(ls[i], `"n":`, `"n":1`, 1)
		case "corpo-rehash":
			body, _, _ := split(ls[i])
			body = strings.Replace(body, `"n":`, `"n":1`, 1)
			ls[i] = body + `,"hash":` + server.Quote(Hash(embeddedPrev(body), body)) + "}"
		case "apaga":
			ls = append(ls[:i], ls[i+1:]...)
		case "repete":
			ls = append(ls[:i+1], ls[i:]...)
		case "troca":
			j := rnd.IntN(len(ls))
			ls[i], ls[j] = ls[j], ls[i]
		case "hash":
			body, _, _ := split(ls[i])
			ls[i] = body + `,"hash":` + server.Quote(Hash("x", body)) + "}"
		case "prev-forjado":
			// o corpo diz outro prev, mas o hash é o do elo verdadeiro: só a conferência do prev pega
			body, _, _ := split(ls[i])
			real := embeddedPrev(body)
			body = strings.Replace(body, `"prev":`+server.Quote(real), `"prev":`+server.Quote("forjado"), 1)
			ls[i] = body + `,"hash":` + server.Quote(Hash(real, body)) + "}"
		case "sem-hash":
			body, _, _ := split(ls[i])
			ls[i] = body + "}"
		case "refeita":
			from := genesis
			if i > 0 {
				_, from, _ = split(ls[i-1])
			}
			var at uint64 // as linhas que ficam antes da trilha refeita
			for range ls[:i] {
				at++
			}
			ls = append(ls[:i], mk(1+rnd.IntN(3), from, at)...)
		case "corta":
			ls = ls[:i]
		case "genese":
			g = "possessio-audit/1:outra"
		}
		var obs []map[string]any
		for _, ln := range ls {
			body, h, ok := split(ln)
			p := embeddedPrev(body)
			obs = append(obs, map[string]any{"ok": ok, "prev": p, "body": body, "hash": h, "h": Hash(p, body)})
		}
		if obs == nil {
			obs = []map[string]any{}
		}
		lines = append(lines, formalobs.Line{ID: fmt.Sprintf("audit-chain-%04d-%s", n, tp), Obs: map[string]any{"genesis": g, "lines": obs},
			Code: map[string]any{"kind": fmt.Sprint(VerifyChain(g, ls))}})
	}
	formalobs.Check(t, 2, "audit-chain-observations.json", "go/audit/formal_model_test.go (TestAuditChainFormalModel)", lines, 1000)
}

// embeddedPrev é o prev escrito no fim do corpo ("prev":"…"), ou "!" (que não é hash nem gênese) se o corpo não
// termina assim.
func embeddedPrev(body string) string {
	k := strings.LastIndex(body, `"prev":"`)
	if k < 0 || !strings.HasSuffix(body, `"`) {
		return "!"
	}
	p := body[k+len(`"prev":"`) : len(body)-1]
	if strings.ContainsAny(p, `"\`) || !strings.HasSuffix(body, `"prev":`+server.Quote(p)) {
		return "!"
	}
	return p
}
