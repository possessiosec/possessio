// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"errors"
	"sort"
	"strings"
	"time"
)

// LearnParams controla o aprendizado.
type LearnParams struct {
	Window         time.Duration // quanto tempo um passo visto vale como "já passou por aqui"
	Coverage       float64       // fração mínima das sessões que a regra precisa explicar (0,9 a 1)
	MaxAnyOf       int           // tamanho máximo do conjunto "viu algum destes"
	MinSessions    int           // sessões distintas para um passo entrar no modelo
	MinOrigins     int           // origens distintas, para uma origem só não ensinar o modelo
	OriginFallback bool          // histórico da origem vale junto com o da sessão
	TaintNotFound  int           // tantas respostas 404 na janela e a origem não ensina mais nada (0 desliga)
}

// DefaultLearnParams são os valores de referência.
func DefaultLearnParams() LearnParams {
	return LearnParams{Window: 30 * time.Minute, Coverage: 0.98, MaxAnyOf: 2, MinSessions: 20, MinOrigins: 10, OriginFallback: true, TaintNotFound: 10}
}

func (p LearnParams) validate() error {
	switch {
	case p.Window <= 0:
		return errors.New("window must be positive")
	case p.Coverage < 0.9 || p.Coverage > 1:
		return errors.New("coverage must be between 0.9 and 1")
	case p.MaxAnyOf < 1 || p.MaxAnyOf > 4:
		return errors.New("maxAnyOf must be between 1 and 4")
	case p.MinSessions < 2 || p.MinOrigins < 2:
		return errors.New("minSessions and minOrigins must be at least 2: one source never teaches the model")
	}
	return nil
}

// Rule é o pré-requisito aprendido de um passo: a sessão precisa ter visto algum passo de AnyOf.
type Rule struct {
	AnyOf    []string `json:"any_of"`
	Coverage float64  `json:"coverage"`
}

// StepInfo é o que o modelo sabe de um passo dentro de uma classe de cliente.
type StepInfo struct {
	Sessions  int             `json:"sessions"`
	Origins   int             `json:"origins"`
	CrossSite int             `json:"cross_site,omitempty"` // sessões em que o passo chegou de outro site
	Rule      *Rule           `json:"rule,omitempty"`
	Next      map[string]Edge `json:"next,omitempty"`       // passo seguinte na mesma sessão -> transição
	MaxRepeat int             `json:"max_repeat,omitempty"` // 99º percentil de vezes que uma sessão repete o passo na janela
}

// Edge é uma transição do grafo de quem segue quem: quantas vezes um passo veio logo depois do outro na mesma
// sessão e o intervalo mais curto plausível entre os dois (1º percentil, em milissegundos; 0 = sem amostra).
type Edge struct {
	Count  int `json:"count"`
	FastMs int `json:"fast_ms,omitempty"`
}

// ModelVersion é a versão que Learn grava. ParseModel aceita também a 1 (sem transições).
const ModelVersion = 2

// Model é o resultado do aprendizado. É rascunho até uma pessoa aprovar (ver Approve).
type Model struct {
	Version    int                            `json:"version"`
	Window     string                         `json:"window"`
	MinSupport int                            `json:"min_support,omitempty"` // saídas mínimas de um passo para julgar transição rara
	Classes    map[string]map[string]StepInfo `json:"classes"`
	Params     LearnParams                    `json:"-"`
}

type stepAgg struct {
	sessions  map[string]bool
	origins   map[string]bool
	cross     map[string]bool
	firstSeen int               // sessões em que a regra foi avaliada (primeira ocorrência)
	preds     map[string]int    // predecessor -> sessões em que apareceu antes
	predSets  []map[string]bool // predecessores de cada sessão, para a cobertura do conjunto
}

// Learn monta o modelo a partir de pedidos já aceitos. Os eventos precisam estar em ordem de tempo.
// Pedido recusado (status 400 ou mais) não ensina nada.
func Learn(events []Event, p LearnParams) (Model, error) {
	if err := p.validate(); err != nil {
		return Model{}, err
	}
	tainted := taintedOrigins(events, p.TaintNotFound)
	tr := newTracker(p.Window, 1<<30, 1<<30)
	agg := map[string]map[string]*stepAgg{}
	classSessions := map[string]map[string]bool{}
	stepSessions := map[string]map[string]map[string]bool{} // classe -> passo -> sessões (para especificidade)
	done := map[string]bool{}                               // sessão+passo já contado
	dfg := newDFG(p.Window)
	for _, e := range events {
		if e.Status >= 400 || IsAsset(e) || tainted[e.Origin] {
			continue
		}
		c, s := Class(e), Step(e)
		ks := keys(e, p.OriginFallback)
		sess := ks[0]
		if classSessions[c] == nil {
			classSessions[c], agg[c], stepSessions[c] = map[string]bool{}, map[string]*stepAgg{}, map[string]map[string]bool{}
		}
		classSessions[c][sess] = true
		if stepSessions[c][s] == nil {
			stepSessions[c][s] = map[string]bool{}
		}
		stepSessions[c][s][sess] = true
		a := agg[c][s]
		if a == nil {
			a = &stepAgg{sessions: map[string]bool{}, origins: map[string]bool{}, cross: map[string]bool{}, preds: map[string]int{}}
			agg[c][s] = a
		}
		a.sessions[sess], a.origins[e.Origin] = true, true
		if e.FetchSite == "cross-site" {
			a.cross[sess] = true
		}
		if IsAction(e) && !done[sess+"\x00"+s] {
			done[sess+"\x00"+s] = true
			set := map[string]bool{}
			for _, k := range ks {
				for _, q := range tr.steps(k, e.Time) {
					if q != s {
						set[q] = true
					}
				}
			}
			for q := range set {
				a.preds[q]++
			}
			a.predSets = append(a.predSets, set)
			a.firstSeen++
		}
		for _, k := range ks {
			tr.record(k, s, e.Time)
		}
		if e.Session != "" { // transição e repetição só com sessão: a origem mistura pessoas atrás do mesmo NAT
			dfg.observe(c, sess, s, e.Time)
		}
	}
	m := Model{Version: ModelVersion, Window: p.Window.String(), MinSupport: p.MinSessions, Classes: map[string]map[string]StepInfo{}, Params: p}
	for c, steps := range agg {
		m.Classes[c] = map[string]StepInfo{}
		total := float64(len(classSessions[c]))
		for s, a := range steps {
			if len(a.sessions) < p.MinSessions || len(a.origins) < p.MinOrigins {
				continue
			}
			info := StepInfo{Sessions: len(a.sessions), Origins: len(a.origins), CrossSite: len(a.cross)}
			if a.firstSeen >= p.MinSessions {
				info.Rule = pickRule(s, a, p, func(q string) float64 { return float64(len(stepSessions[c][q])) / total })
			}
			m.Classes[c][s] = info
		}
	}
	dfg.fill(&m, p)
	return m, nil
}

// pickRule escolhe o pré-requisito. Entre os predecessores que sozinhos explicam a cobertura pedida,
// fica o mais específico (o que menos sessões da classe visitam). Se nenhum explica sozinho, monta um
// conjunto "algum destes" guloso. Se nem o conjunto chega lá, o passo é ponto de entrada e fica sem regra.
func pickRule(target string, a *stepAgg, p LearnParams, freq func(string) float64) *Rule {
	n := float64(a.firstSeen)
	type cand struct {
		step string
		cov  float64
		freq float64
	}
	var cs []cand
	for q, k := range a.preds {
		cs = append(cs, cand{q, float64(k) / n, freq(q)})
	}
	sort.Slice(cs, func(i, j int) bool {
		if si, sj := samePath(cs[i].step, target), samePath(cs[j].step, target); si != sj {
			return si // a página do próprio formulário é o pré-requisito mais forte
		}
		if cs[i].freq != cs[j].freq {
			return cs[i].freq < cs[j].freq
		}
		return cs[i].step < cs[j].step
	})
	for _, c := range cs {
		if c.cov >= p.Coverage {
			return &Rule{AnyOf: []string{c.step}, Coverage: c.cov}
		}
	}
	covered := make([]bool, len(a.predSets))
	var chosen []string
	total := 0
	for len(chosen) < p.MaxAnyOf {
		best, gain := "", 0
		for _, c := range cs {
			g := 0
			for i, set := range a.predSets {
				if !covered[i] && set[c.step] {
					g++
				}
			}
			if g > gain || (g == gain && g > 0 && c.step < best) {
				best, gain = c.step, g
			}
		}
		if gain == 0 {
			break
		}
		chosen = append(chosen, best)
		for i, set := range a.predSets {
			if set[best] {
				covered[i] = true
			}
		}
		total += gain
		if float64(total)/n >= p.Coverage {
			sort.Strings(chosen)
			return &Rule{AnyOf: chosen, Coverage: float64(total) / n}
		}
	}
	return nil
}

// samePath diz se dois passos são do mesmo caminho (ver o formulário e enviá-lo).
func samePath(a, b string) bool {
	return stepPath(a) == stepPath(b)
}

func stepPath(s string) string {
	f := strings.Fields(s)
	if len(f) < 2 {
		return s
	}
	return f[1]
}

// taintedOrigins devolve as origens que não ensinam nada: as que tiveram algum pedido apontado por outro
// componente ou recusado com 403, e as que acumularam respostas 404 (varredura). Vale para a janela toda,
// inclusive para o que a origem fez antes de ser apontada: quem ataca não ensina o que é normal.
func taintedOrigins(events []Event, notFound int) map[string]bool {
	out, nf := map[string]bool{}, map[string]int{}
	for _, e := range events {
		switch {
		case e.Flagged || e.Status == 403:
			out[e.Origin] = true
		case e.Status == 404:
			nf[e.Origin]++
			if notFound > 0 && nf[e.Origin] >= notFound {
				out[e.Origin] = true
			}
		}
	}
	return out
}
