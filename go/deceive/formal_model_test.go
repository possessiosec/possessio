// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/internal/formalobs"
	"possessiosec.com/possessio/go/internal/seeded"
)

// Ligação do desvio com o modelo formal (formal/PossessioFormal/Suite/Deceive.lean, divert).
//
// Sequências de pedidos sobre duas rotas e três sessões, com o modo de cada rota mudando entre os passos, origens
// entrando e saindo da lista de exceção (com e sem validade), a zona ficando cheia e o relógio andando, para que
// sessões presas vençam no meio da sequência. As peças, em separado: o modo da rota (Mode), a exceção (Contains),
// a capacidade (o valor que a CapacityFunc devolve no passo) e o sinal do classificador (só resultados que não
// dependem de contagem, para que perguntar não mude o classificador). O teste grava o que Decide devolveu e as
// sessões presas depois de cada passo (chave e fim do prazo em segundos).

type formalClock struct{ t time.Time }

func (c *formalClock) Now() time.Time { return c.t }

func TestDeceiveFormalModel(t *testing.T) {
	const maxSession = 60
	base := time.Unix(1_000_000, 0)
	rnd := seeded.New(20261209)
	routes := []string{"/pix", "/saldo"}
	sessions := []string{"s0", "s1", "s2"}
	sources := []string{"o0", "o1", "o2"}
	high := []Outcome{JTIReplay, CanaryUsed, TokenBoundToOtherDevice, CertRevokedWithToken, CertUnknownWithToken}
	low := []Outcome{Valid, ExpiredToken, ClockSkew, OtherRefusal}
	modes := []Mode{Off, Monitor, Enforce}
	var lines []formalobs.Line
	for n := 0; n < 1200; n++ {
		clock := &formalClock{t: base}
		rm := NewRouteModes(Criteria{}, AuditFunc(func(AuditEvent) {}), clock)
		ex := NewExceptionList(clock)
		room := true
		d := NewDiversion(rm, NewClassifier(DefaultThresholds(), clock), ex, CapacityFunc(func(string) bool { return room }),
			maxSession*time.Second, AuditFunc(func(AuditEvent) {}), clock)
		// Modo inicial de cada rota: na maioria enforce, para que haja desvio.
		for _, r := range routes {
			rm.modes[r] = modes[[]int{1, 2, 2, 2, 0}[rnd.IntN(5)]]
		}
		var steps []map[string]any
		var actions, states []string
		for k, nsteps := 0, 4+rnd.IntN(14); k < nsteps; k++ {
			switch rnd.IntN(10) {
			case 0:
				rm.modes[routes[rnd.IntN(2)]] = modes[rnd.IntN(3)]
			case 1:
				ex.Add(sources[rnd.IntN(3)], "formal")
			case 2:
				ex.AddFor(sources[rnd.IntN(3)], "formal", time.Duration(1+rnd.IntN(40))*time.Second)
			case 3:
				ex.Remove(sources[rnd.IntN(3)])
			}
			room = rnd.IntN(5) != 0
			clock.t = clock.t.Add(time.Duration([]int{0, 1, 5, 20, 59, 60, 61, 90}[rnd.IntN(8)]) * time.Second)
			ri, si := rnd.IntN(2), rnd.IntN(3)
			e := GateEvent{Route: routes[ri], Source: sources[rnd.IntN(3)], Session: sessions[si], Path: "/p"}
			if rnd.IntN(3) != 0 {
				e.Outcome = high[rnd.IntN(len(high))]
			} else {
				e.Outcome = low[rnd.IntN(len(low))]
			}
			mode := rm.Mode(e.Route)
			excepted := ex.Contains(e.Source)
			hc := d.classifier.HighConfidence(e)
			v := d.Decide(e)
			steps = append(steps, map[string]any{"mode": strings.ToLower(mode.String()), "key": ri*3 + si, "excepted": excepted,
				"room": room, "highConfidence": hc, "now": int(clock.t.Sub(base) / time.Second)})
			actions = append(actions, strings.ToLower(v.Action.String()))
			states = append(states, stickyString(d, base, routes, sessions))
		}
		lines = append(lines, formalobs.Line{ID: fmt.Sprintf("deceive-%04d", n), Obs: map[string]any{"maxSession": maxSession, "steps": steps},
			Code: map[string]any{"kind": strings.Join(actions, ","), "reason": strings.Join(states, " ")}})
	}
	formalobs.Check(t, 2, "deceive-observations.json", "go/deceive/formal_model_test.go (TestDeceiveFormalModel)", lines, 1000)
}

// stickyString escreve as sessões presas como "chave:fim" em ordem de chave, ou "-" se não há nenhuma.
func stickyString(d *Diversion, base time.Time, routes, sessions []string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	keys := make([]int, 0)
	until := map[int]int{}
	for ri, r := range routes {
		for si, s := range sessions {
			if st, ok := d.sticky[r+"\x00"+s]; ok {
				k := ri*len(sessions) + si
				keys = append(keys, k)
				until[k] = int(st.until.Sub(base) / time.Second)
			}
		}
	}
	if len(keys) != len(d.sticky) {
		panic("sessão presa fora das chaves do teste")
	}
	sort.Ints(keys)
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%d:%d", k, until[k]))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ";")
}
