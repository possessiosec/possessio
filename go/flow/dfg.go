// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"sort"
	"time"
)

// dfg aprende o grafo de quem segue quem (directly-follows graph) por classe de cliente, com o intervalo entre
// os dois passos e quantas vezes cada sessão repete cada passo na janela. Só sessões entram: a origem mistura
// pessoas diferentes atrás do mesmo endereço.
type dfg struct {
	window time.Duration
	last   map[string]stepAt                         // classe+sessão -> último passo
	edges  map[string]map[string]map[string]*edgeAgg // classe -> de -> para
	reps   map[string]map[string]*repAgg             // classe -> passo
}

type stepAt struct {
	step string
	at   time.Time
}

type edgeAgg struct {
	sessions map[string]bool
	count    int
	gapsMs   []int64
}

type repAgg struct {
	cur map[string]*repRun // sessão -> contagem na janela corrente
	max map[string]int     // sessão -> maior contagem numa janela
}

type repRun struct {
	n     int
	first time.Time
}

func newDFG(window time.Duration) *dfg {
	return &dfg{window: window, last: map[string]stepAt{}, edges: map[string]map[string]map[string]*edgeAgg{},
		reps: map[string]map[string]*repAgg{}}
}

func (d *dfg) observe(class, sess, step string, at time.Time) {
	key := class + "\x00" + sess
	if prev, ok := d.last[key]; ok && at.Sub(prev.at) <= d.window && prev.step != step {
		byFrom := d.edges[class]
		if byFrom == nil {
			byFrom = map[string]map[string]*edgeAgg{}
			d.edges[class] = byFrom
		}
		byTo := byFrom[prev.step]
		if byTo == nil {
			byTo = map[string]*edgeAgg{}
			byFrom[prev.step] = byTo
		}
		a := byTo[step]
		if a == nil {
			a = &edgeAgg{sessions: map[string]bool{}}
			byTo[step] = a
		}
		a.count++
		a.sessions[sess] = true
		a.gapsMs = append(a.gapsMs, at.Sub(prev.at).Milliseconds())
	}
	d.last[key] = stepAt{step, at}
	byStep := d.reps[class]
	if byStep == nil {
		byStep = map[string]*repAgg{}
		d.reps[class] = byStep
	}
	r := byStep[step]
	if r == nil {
		r = &repAgg{cur: map[string]*repRun{}, max: map[string]int{}}
		byStep[step] = r
	}
	run := r.cur[sess]
	if run == nil || at.Sub(run.first) > d.window {
		run = &repRun{first: at}
		r.cur[sess] = run
	}
	run.n++
	if run.n > r.max[sess] {
		r.max[sess] = run.n
	}
}

// fill grava no modelo as transições entre passos que já estão no modelo. Transição vista em uma sessão só
// fica de fora (para o modelo nunca guardar o caminho de uma pessoa); ela continua rara para o avaliador.
// O intervalo mínimo plausível só sai com MinSessions sessões na transição.
func (d *dfg) fill(m *Model, p LearnParams) {
	for c, steps := range m.Classes {
		for from, info := range steps {
			for to, a := range d.edges[c][from] {
				if _, ok := steps[to]; !ok || len(a.sessions) < 2 {
					continue
				}
				e := Edge{Count: a.count}
				if len(a.sessions) >= p.MinSessions {
					e.FastMs = clampInt(percentile(a.gapsMs, 1))
				}
				if info.Next == nil {
					info.Next = map[string]Edge{}
				}
				info.Next[to] = e
			}
			if r := d.reps[c][from]; r != nil && len(r.max) >= p.MinSessions {
				counts := make([]int64, 0, len(r.max))
				for _, n := range r.max {
					counts = append(counts, int64(n))
				}
				info.MaxRepeat = clampInt(percentile(counts, 99))
			}
			steps[from] = info
		}
	}
}

// percentile pelo posto mais próximo (sempre um valor observado, sem interpolação: o resultado é o mesmo em
// qualquer máquina). Ordena a fatia recebida.
func percentile(v []int64, pct int) int64 {
	if len(v) == 0 {
		return 0
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	rank := (pct*len(v) + 99) / 100 // teto de pct% de n
	if rank < 1 {
		rank = 1
	}
	return v[rank-1]
}

// clampInt cabe o valor na faixa que ParseModel aceita (0 a 2^31 − 1), sem truncar em silêncio.
func clampInt(v int64) int {
	switch {
	case v < 0:
		return 0
	case v > 1<<31-1:
		return 1<<31 - 1
	}
	return int(v)
}
