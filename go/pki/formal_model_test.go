// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pki_test

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/formalobs"
	"possessiosec.com/possessio/go/internal/seeded"
	"possessiosec.com/possessio/go/pki"
)

// Ligação do contador de cRLNumber com o modelo formal (formal/PossessioFormal/Suite/CrlNumber.lean, next,
// accepts e publish).
//
// Sequências de operações sobre as duas intermediárias em sobreposição, num armazenamento em arquivo: consultar o
// próximo número, publicar com o número escolhido pelo publicador, publicar com um número pedido, reservar um
// número e reiniciar o processo (um publicador novo sobre o mesmo arquivo). Os números pedidos ficam perto do
// último, para que repetição, rollback e salto apareçam muitas vezes; zero entra também. O teste grava o
// resultado de cada passo (o número devolvido, ou se o pedido foi aceito) e o último número de cada intermediária
// depois dele.

func TestCrlNumberFormalModel(t *testing.T) {
	rnd := seeded.New(20261209)
	signers := []pki.CaSigner{hier.Current.Signer(), hier.Next.Signer()}
	ops := []string{"next", "publish", "publishNumber", "accept", "restart"}
	var lines []formalobs.Line
	for n := 0; n < 400; n++ {
		st, path := fileStore(t)
		p := pki.NewCRLPublisher(st)
		last := []int64{0, 0}
		var steps []map[string]any
		var results, states []string
		for k, nsteps := 0, 3+rnd.IntN(10); k < nsteps; k++ {
			op := ops[[]int{0, 1, 1, 1, 2, 2, 2, 3, 3, 4}[rnd.IntN(10)]]
			aki := rnd.IntN(2)
			sg := signers[aki]
			num := last[aki] + int64(rnd.IntN(5)) - 2
			if num < 0 {
				num = 0
			}
			r := ""
			switch op {
			case "next":
				v, err := p.Next(sg.Certificate())
				if err != nil {
					t.Fatal(err)
				}
				r = v.String()
			case "publish":
				_, v, err := p.Publish(sg, now, now.Add(time.Hour), nil)
				if err != nil {
					t.Fatal(err)
				}
				r = v.String()
			case "publishNumber":
				_, err := p.PublishNumber(sg, big.NewInt(num), now, now.Add(time.Hour), nil)
				r = okOrRefused(err)
			case "accept":
				r = okOrRefused(p.Accept(sg.Certificate(), big.NewInt(num)))
			case "restart":
				p = pki.NewCRLPublisher(pki.NewFileCRLNumberStore(path))
				r = "-"
			}
			var now []string
			for i, s := range signers {
				rec, err := p.Last(s.Certificate())
				if err != nil {
					t.Fatal(err)
				}
				last[i] = 0
				if rec != nil {
					last[i] = rec.Number.Int64()
				}
				now = append(now, fmt.Sprint(last[i]))
			}
			steps = append(steps, map[string]any{"op": op, "aki": aki, "n": num})
			results = append(results, r)
			states = append(states, strings.Join(now, ":"))
		}
		lines = append(lines, formalobs.Line{ID: fmt.Sprintf("crl-number-%04d", n), Obs: map[string]any{"steps": steps},
			Code: map[string]any{"kind": strings.Join(results, ","), "reason": strings.Join(states, " ")}})
	}
	formalobs.Check(t, 2, "crl-number-observations.json", "go/pki/formal_model_test.go (TestCrlNumberFormalModel)", lines, 300)
}

func okOrRefused(err error) string {
	if err != nil {
		return "refused"
	}
	return "ok"
}
