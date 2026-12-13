// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/netconn"
)

// Ligação da fence com o modelo formal (formal/PossessioFormal/Suite/Fence.lean: handle, tick, start, clear).
//
// Sequências sorteadas com semente fixa de comandos assinados (válidos, com chave desconhecida, vencidos, de outro
// host, repetidos, fora do escopo), ciclos do relógio com e sem saúde, reinícios e o clear local rodam numa Fence de
// verdade, com um backend de teste cujo resultado de cada instalação é escolhido no passo. Antes de cada passo o
// teste pergunta às peças em separado (verify das assinaturas, normalize e a lista de portas, o plano que a
// simulação faria e o hash dele); depois grava o resultado e o estado (última sequência, regra ativa, se está
// confirmada, a confirmada que ela substituiu, falhas de saúde seguidas). O oráculo do modelo refaz a sequência com
// as mesmas respostas e formal/check.ts exige o mesmo resultado e o mesmo estado em todo passo.

const fenceObservations = "fence-observations.json"

// formalBackend é um backend de uma linha por operação; o runner decide se cada instalação dá certo.
type formalBackend struct{}

func (formalBackend) Name() string                      { return "formal" }
func (formalBackend) Paths() []string                   { return nil }
func (formalBackend) ApplyCmds(r Normalized) [][]string { return [][]string{{"apply", r.key()}} }
func (formalBackend) RemoveCmds(p uint16) [][]string    { return [][]string{{"remove", fmt.Sprint(p)}} }
func (formalBackend) CheckCmds(p uint16) [][]string     { return [][]string{{"check", fmt.Sprint(p)}} }
func (formalBackend) Marker(uint16) string              { return "" }

// formalRunner responde às instalações com a fila do passo (vazia: dá certo).
type formalRunner struct{ queue []bool }

func (r *formalRunner) Run(argv []string) ([]byte, error) {
	if argv[0] == "apply" && len(r.queue) > 0 {
		ok := r.queue[0]
		r.queue = r.queue[1:]
		if !ok {
			return nil, errors.New("exit 1")
		}
	}
	return nil, nil
}

const fenceBase = 100000 // segundos somados ao relógio do teste para o modelo trabalhar em Nat

func TestFenceFormalModel(t *testing.T) {
	rng := newFormalRand(20261209)
	ana, bruno, eve := newOp("ana"), newOp("bruno"), newOp("eve")
	ops := map[string]ed25519.PublicKey{"ana": ana.pub, "bruno": bruno.pub}
	rules := []Rule{
		{Port: 80, Proto: "tcp", Allow: []string{"10.0.0.5/32"}},
		{Port: 80, Proto: "tcp", Allow: []string{"10.0.0.0/24"}},
		{Port: 80, Proto: "tcp", Allow: []string{"192.0.2.0/24"}}, // nenhuma conexão vista: trava a própria porta
		{Port: 443, Proto: "tcp", Allow: []string{"10.0.0.5/32"}}, // porta fora da lista local
		{Port: 80, Proto: "udp", Allow: []string{"10.0.0.5/32"}},  // só tcp
	}
	conns := []netconn.Conn{
		{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("10.0.0.5:4000")},
		{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("203.0.113.7:4001")},
	}
	var lines []string
	// As primeiras 500 sequências são sorteadas por inteiro; as 300 seguintes começam por um roteiro (simula, aplica
	// e confirma uma regra, depois simula e aplica outra por cima) para exercitar a regra provisória que substitui
	// uma confirmada, o que o sorteio puro quase nunca alcança.
	script := []string{ActionSimulate, ActionApply, ActionConfirm, ActionSimulate, ActionApply}
	for trace := 0; trace < 800; trace++ {
		guided := trace >= 500
		ra, rb := rules[rng.IntN(3)], rules[rng.IntN(3)]
		required := 1 + rng.IntN(2)
		pol := Policy{Host: "web-01", Ports: []uint16{80}, Operators: ops, RequiredApply: required}
		run := &formalRunner{}
		mk := func(st State) *Fence {
			f, err := New(pol, formalBackend{}, run, st)
			if err != nil {
				t.Fatal(err)
			}
			f.Conns = func() []netconn.Conn { return conns }
			return f
		}
		f := mk(State{})
		healthy := true
		f.Health = func() bool { return healthy }
		now := t0
		var seq uint64
		var wires [][]byte
		var hashes []string
		simRule := map[string]Rule{} // só para o sorteio: a regra de cada simulação feita
		var simmed []string
		var lastApplied *Rule
		ruleKeys := map[string]int{}
		ruleNat := func(key string) int {
			if _, ok := ruleKeys[key]; !ok {
				ruleKeys[key] = len(ruleKeys) + 1
			}
			return ruleKeys[key]
		}
		ids := map[string]int{}
		idNat := func(id string) int {
			if id == "" {
				return 0
			}
			if _, ok := ids[id]; !ok {
				ids[id] = len(ids) + 1
			}
			return ids[id]
		}
		hashNat := func(h string) int {
			for i, x := range hashes {
				if x == h {
					return i + 1
				}
			}
			hashes = append(hashes, h)
			return len(hashes)
		}
		at := func(x time.Time) int64 { return fenceBase + int64(x.Sub(t0)/time.Second) }
		var steps []map[string]any
		var results, states []string
		type usedID struct {
			id  string
			exp time.Time
		}
		var used []usedID
		for step := 0; step < 24; step++ {
			now = now.Add(time.Duration(rng.IntN(120)) * time.Second)
			if rng.IntN(16) == 0 {
				now = now.Add(time.Duration(300+rng.IntN(2000)) * time.Second)
			}
			installOk, restoreOk := rng.IntN(6) != 0, rng.IntN(6) != 0
			if guided && step < 2 {
				installOk = true
			}
			if guided && step == 4 {
				installOk = rng.IntN(2) == 0
			}
			obs := map[string]any{"now": at(now), "installOk": installOk, "restoreOk": restoreOk}
			var result string
			k := rng.IntN(20)
			inScript := guided && step < len(script)
			if inScript {
				k = 1
			}
			switch {
			case k < 14:
				var wire []byte
				var c Command
				if k == 0 && len(wires) > 0 {
					wire = wires[rng.IntN(len(wires))] // o mesmo comando de novo
				} else {
					seq++
					c = Command{V: 1, ID: fmt.Sprintf("c-%d-%d", trace, seq), Host: "web-01", Seq: seq,
						IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
						Rule: rules[[]int{0, 0, 0, 1, 1, 2, 3, 4}[rng.IntN(8)]]}
					c.Action = []string{ActionSimulate, ActionSimulate, ActionSimulate, ActionApply, ActionApply, ActionApply, ActionConfirm, ActionConfirm, ActionConfirm, ActionRemove}[rng.IntN(10)]
					if inScript && step < len(script) {
						c.Action = script[step]
						c.Rule = ra
						if step >= 3 {
							c.Rule = rb
						}
					}
					reused := false
					v := rng.IntN(36)
					if inScript {
						v = 99
					}
					switch v {
					case 0:
						c.ExpiresAt = now.Add(16 * time.Minute).Format(time.RFC3339)
					case 1:
						c.IssuedAt, c.ExpiresAt = now.Add(5*time.Minute).Format(time.RFC3339), now.Add(10*time.Minute).Format(time.RFC3339)
					case 2:
						c.IssuedAt, c.ExpiresAt = now.Add(-11*time.Minute).Format(time.RFC3339), now.Add(-time.Minute).Format(time.RFC3339)
					case 3:
						c.Host = "web-02"
					case 4:
						if seq > 2 {
							c.Seq = seq - 2
						}
					case 5, 6:
						// id já usado, com seq novo: só a lista de vistos recusa. Só ids ainda na janela: a Fence
						// esquece o id que venceu há mais que a tolerância de relógio (pruneSeen), e o modelo
						// não descreve esse esquecimento; um id vencido já não tem comando válido para repetir.
						var live []string
						for _, u := range used {
							if !now.After(u.exp.Add(ClockSkew)) {
								live = append(live, u.id)
							}
						}
						if len(live) > 0 {
							c.ID = live[rng.IntN(len(live))]
							reused = true
						}
					}
					// o prazo do primeiro uso: o que a Fence guarda é o do comando consumido, que vence depois
					if e, err := time.Parse(time.RFC3339, c.ExpiresAt); err == nil && !slices.ContainsFunc(used, func(u usedID) bool { return u.id == c.ID }) {
						used = append(used, usedID{c.ID, e})
					}
					if c.Action == ActionApply {
						switch {
						case inScript && len(simmed) > 0:
							c.PlanHash = simmed[len(simmed)-1]
						case len(simmed) > 0 && rng.IntN(8) != 0:
							back := len(simmed)
							if back > 3 {
								back = 3
							}
							c.PlanHash = simmed[len(simmed)-1-rng.IntN(back)]
						default:
							c.PlanHash = fmt.Sprintf("nenhum-%d", rng.IntN(3))
						}
						c.AcceptUnseenGate = rng.IntN(5) == 0
						if r, ok := simRule[c.PlanHash]; ok && (inScript || rng.IntN(5) != 0) {
							c.Rule = r
						}
					}
					if inScript {
						c.AcceptUnseenGate = true
					}
					if c.Action == ActionConfirm && lastApplied != nil && (inScript || rng.IntN(4) != 0) {
						c.Rule = *lastApplied
					}
					signerSets := [][]op{{ana}, {bruno}, {ana, bruno}, {ana, bruno}, {ana, bruno}, {ana, bruno}, {ana, bruno}, {ana, bruno}, {ana, ana}, {ana}, {eve}, {ana, eve}}
					signers := signerSets[rng.IntN(len(signerSets))]
					if inScript {
						signers = []op{ana, bruno}
					}
					w, err := Sign(c, nil, signers[0].id, signers[0].priv)
					if err != nil {
						t.Fatal(err)
					}
					for _, s := range signers[1:] {
						if w, err = AddSignature(w, s.id, s.priv); err != nil {
							t.Fatal(err)
						}
					}
					wire = w
					if !reused { // repetido mais tarde, já fora da janela do id, e a Fence o aceitaria (ver acima)
						wires = append(wires, w)
					}
				}
				// As peças, em separado: assinaturas, o comando, o escopo e o plano que a simulação faria.
				vc, signers, reason := verify(wire, ops)
				// Com assinatura recusada o corpo não é lido: o modelo recusa antes de olhar o resto, e o comando
				// repetido fica com campos vazios.
				if reason == "" {
					c = vc
				}
				iss, err1 := time.Parse(time.RFC3339, c.IssuedAt)
				exp, err2 := time.Parse(time.RFC3339, c.ExpiresAt)
				if err1 != nil || err2 != nil {
					iss, exp = t0, t0
				}
				n, nerr := normalize(c.Rule)
				inScope := pol.Ports[0] == c.Rule.Port
				if c.Action != ActionRemove {
					inScope = nerr == nil && inScope
				}
				rk := 0
				if nerr == nil {
					rk = ruleNat(n.key())
				}
				cmd := map[string]any{"id": idNat(c.ID), "seq": c.Seq, "otherHost": c.Host != pol.Host, "issuedAt": at(iss), "expiresAt": at(exp),
					"action": c.Action, "rule": rk, "inScope": inScope, "acceptUnseenGate": c.AcceptUnseenGate,
					"sigOk": reason == "", "signers": len(signers)}
				if c.Action == ActionApply {
					cmd["planHash"] = hashNat(c.PlanHash)
				}
				obs["op"], obs["cmd"] = "cmd", cmd
				if nerr == nil && c.Action == ActionSimulate {
					p := f.plan(n)
					obs["allowedSeen"], obs["planHash"] = p.AllowedSourceSeen, hashNat(hashPlan(p))
				}
				// A fila segue o modelo: só apply instala a regra nova; confirm atrasado só reinstala a anterior.
				run.queue = []bool{installOk, restoreOk}
				if c.Action != ActionApply {
					run.queue = []bool{restoreOk}
				}
				rep, _ := f.Handle(wire, now)
				result = rep.Result
				if rep.Result == ResultOK && c.Action == ActionSimulate {
					simRule[rep.PlanHash] = c.Rule
					simmed = append(simmed, rep.PlanHash)
				}
				if rep.Result == ResultOK && c.Action == ActionApply {
					r := c.Rule
					lastApplied = &r
				}
			case k < 17:
				healthy = rng.IntN(3) != 0
				obs["op"], obs["healthy"] = "tick", healthy
				run.queue = []bool{restoreOk}
				f.Tick(now)
				result = "-"
			case k < 19:
				obs["op"] = "start"
				st := f.State()
				f = mk(st)
				f.Health = func() bool { return healthy }
				run.queue = []bool{restoreOk, restoreOk}
				f.Start(now)
				result = "-"
			default:
				obs["op"] = "clear"
				f.Clear()
				result = "-"
			}
			run.queue = nil
			steps = append(steps, obs)
			results = append(results, result)
			st := f.State()
			s := fmt.Sprintf("%d:", st.LastSeq)
			if a := st.Active[80]; a != nil {
				na, _ := a.normalized()
				s += fmt.Sprintf("%d:%t:", ruleNat(na.key()), a.Confirmed)
				if a.Previous != nil {
					np, _ := a.Previous.normalized()
					s += fmt.Sprint(ruleNat(np.key()))
				} else {
					s += "-"
				}
			} else {
				s += "-:-:-"
			}
			states = append(states, s+fmt.Sprintf(":%d", f.fails))
		}
		line, err := json.Marshal(map[string]any{"id": fmt.Sprintf("trace-%03d", trace),
			"obs":  map[string]any{"requiredApply": required, "confirmWindow": int(DefaultConfirm / time.Second), "steps": steps},
			"code": map[string]any{"kind": strings.Join(results, ","), "reason": strings.Join(states, " ")}})
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(line))
	}
	var b bytes.Buffer
	b.WriteString("{\n \"$comment\": \"Gravado por go/sensor/internal/fence/formal_model_test.go (TestFenceFormalModel): sequências de comandos, ciclos, reinícios e clear, o que as peças disseram e o resultado e o estado da Fence em cada passo. Entrada de `lake exe oracle fence`. Não editar à mão.\",\n \"cases\": [\n")
	b.WriteString(strings.Join(lines, ",\n"))
	b.WriteString("\n ]\n}\n")
	path := filepath.Join("..", "..", "..", "..", "spec", "contract", fenceObservations)
	if os.Getenv("POSSESSIO_WRITE_OBSERVATIONS") == "1" {
		if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	have, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), fenceObservations)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, b.Bytes()) {
		t.Fatalf("spec/contract/%s não é o que a fence produz hoje; regrave com POSSESSIO_WRITE_OBSERVATIONS=1 e rode bun formal/check.ts", fenceObservations)
	}
}

// formalRand é o gerador com semente dos casos (o mesmo splitmix64 de go/internal/seeded, que este módulo não
// importa): reproduzível, e não é usado para nada secreto.
type formalRand struct{ s uint64 }

func newFormalRand(seed uint64) *formalRand { return &formalRand{s: seed} }

func (r *formalRand) Uint64() uint64 {
	r.s += 0x9e3779b97f4a7c15
	z := r.s
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// IntN sorteia em [0, n) sem viés.
func (r *formalRand) IntN(n int) int {
	if n <= 0 {
		panic("formalRand: IntN com n <= 0")
	}
	bound := uint64(n)
	limit := -bound % bound
	for {
		v := r.Uint64()
		if v < limit {
			continue
		}
		x := v % bound
		if x > math.MaxInt {
			panic("formalRand: resto fora da faixa de int")
		}
		return int(x)
	}
}
