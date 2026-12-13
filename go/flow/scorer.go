// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package flow

import (
	"sync"
	"time"
)

// Level é a força do sinal. O sinal nunca recusa um pedido sozinho.
type Level int

const (
	None   Level = iota
	Low          // só registra e soma ao risco
	Medium       // candidato a prova fresca ou a subir a paranoia do WAF na sessão
	High         // vários passos fora do caminho na mesma sessão: candidato a desvio, junto com outro sinal
)

func (l Level) String() string {
	return [...]string{"none", "low", "medium", "high"}[l]
}

// Motivos estáveis, para telemetria.
const (
	ReasonMissingPrerequisite = "flow.missing_prerequisite"
	ReasonClassMismatch       = "flow.class_mismatch"
	ReasonUnknownAction       = "flow.unknown_action"
	ReasonCrossSiteAction     = "flow.cross_site_action"
	ReasonExcessiveRepeat     = "flow.excessive_repeat" // a sessão repetiu o passo muito além do que as sessões aprendidas repetem
	ReasonRareTransition      = "flow.rare_transition"  // passo quase nunca vem depois do anterior (grafo de quem segue quem)
	ReasonTooFast             = "flow.too_fast"         // intervalo desde o passo anterior abaixo do mais curto plausível
)

// Limites dos sinais do grafo. Ficam fixos no código (não no modelo) para o mesmo modelo dar o mesmo sinal em
// qualquer gate.
const (
	rareBelow    = 0.01 // probabilidade suavizada abaixo disto é transição rara
	smoothing    = 0.5  // suavização aditiva: transição nunca vista não vale zero
	repeatFactor = 2    // repetição acima de repeatFactor × max_repeat + repeatSlack é excessiva
	repeatSlack  = 3
)

// Signal é a resposta do Scorer a um pedido.
type Signal struct {
	Level  Level
	Reason string
	Step   string
	Class  string
	Need   []string // o que a sessão deveria ter visto antes
	Also   []string // outros motivos do mesmo pedido, além de Reason
	// Uncertain: o passo não segue o anterior, mas segue um dos anteriores. É o que abas paralelas e o botão
	// voltar fazem; o avaliador não inventa transação e não marca transição rara.
	Uncertain bool
}

func (sig *Signal) add(l Level, reason string) {
	if l > sig.Level {
		if sig.Reason != "" {
			sig.Also = append(sig.Also, sig.Reason)
		}
		sig.Level, sig.Reason = l, reason
		return
	}
	sig.Also = append(sig.Also, reason)
}

// Scorer aplica um modelo ao tráfego ao vivo. Seguro para uso concorrente: o modelo é só leitura e o
// histórico fica dividido em faixas, cada uma com o próprio cadeado, para pedidos de sessões diferentes não
// esperarem uns pelos outros.
type Scorer struct {
	m        Model
	out      map[string]map[string]outStat // classe -> passo -> saídas (para a probabilidade da transição)
	shards   []shard
	fallback bool
	escalate int
}

type shard struct {
	mu sync.Mutex
	tr *tracker
	_  [48]byte // uma faixa por linha de cache: cadeados vizinhos não disputam a mesma linha
}

type outStat struct{ total, distinct int }

// shardMin é o mínimo de chaves por faixa: abaixo disso uma faixa só (o teto de memória fica exato).
const (
	shardCount = 32
	shardMin   = 64
)

// NewScorer cria o avaliador. maxKeys limita a memória (sessões e origens lembradas); escalate é quantos
// passos distintos fora do caminho, na mesma sessão, levam o sinal a High.
func NewScorer(m Model, window time.Duration, originFallback bool, maxKeys, escalate int) *Scorer {
	if maxKeys < 1 {
		maxKeys = 100_000
	}
	if escalate < 2 {
		escalate = 3
	}
	n := 1
	if maxKeys >= shardCount*shardMin {
		n = shardCount
	}
	s := &Scorer{m: m, out: map[string]map[string]outStat{}, shards: make([]shard, n), fallback: originFallback, escalate: escalate}
	for i := range s.shards {
		s.shards[i].tr = newTracker(window, maxKeys/n, 256)
	}
	for c, steps := range m.Classes {
		s.out[c] = map[string]outStat{}
		for st, info := range steps {
			o := outStat{distinct: len(info.Next)}
			for _, e := range info.Next {
				o.total += e.Count
			}
			s.out[c][st] = o
		}
	}
	return s
}

func (s *Scorer) shard(key string) *shard {
	if len(s.shards) == 1 {
		return &s.shards[0]
	}
	h := uint32(2166136261) // FNV-1a
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return &s.shards[h%shardCount] // len(s.shards) é 1 (tratado acima) ou shardCount
}

// Observe avalia o pedido contra o histórico e depois anota o pedido no histórico. É chamado antes de
// a resposta existir, então Status é ignorado: um passo recusado também conta como visto (ver ST-392).
func (s *Scorer) Observe(e Event) Signal {
	if IsAsset(e) {
		return Signal{}
	}
	c, st := Class(e), Step(e)
	ks := keys(e, s.fallback)
	sig := Signal{Step: st, Class: c}
	info, known := s.m.Classes[c][st]
	switch {
	case !known && !IsAction(e):
		// rota de leitura desconhecida é assunto do contrato do guard, não do caminho
	case !known:
		sig.Level, sig.Reason = Low, ReasonUnknownAction
		for oc, steps := range s.m.Classes {
			if _, ok := steps[st]; ok && oc != c {
				sig.Level, sig.Reason = Medium, ReasonClassMismatch
				if r := steps[st].Rule; r != nil {
					sig.Need = r.AnyOf
				}
			}
		}
	case info.Rule != nil && !s.seenAny(ks, info.Rule.AnyOf, e.Time):
		sig.Level, sig.Reason, sig.Need = Medium, ReasonMissingPrerequisite, info.Rule.AnyOf
	case IsAction(e) && e.FetchSite == "cross-site" && info.CrossSite == 0:
		sig.Level, sig.Reason = Medium, ReasonCrossSiteAction
	}
	if e.Session != "" { // o grafo só vale por sessão: atrás de um NAT a origem mistura pessoas
		sh := s.shard(ks[0])
		sh.mu.Lock()
		prev, np, n := sh.tr.advance(ks[0], st, e.Time)
		sh.mu.Unlock()
		if known {
			s.graph(&sig, c, st, info, prev[:np], n, e.Time)
		}
	}
	for _, k := range ks {
		sh := s.shard(k)
		sh.mu.Lock()
		if sig.Level >= Medium && sh.tr.miss(k, st, e.Time) >= s.escalate {
			sig.Level = High
		}
		sh.tr.record(k, st, e.Time)
		sh.mu.Unlock()
	}
	return sig
}

// graph aplica os sinais do grafo de quem segue quem: repetição, transição rara e intervalo curto demais. Todos
// exigem amostra suficiente no modelo; sem ela o passo é desconhecido, nunca ataque.
func (s *Scorer) graph(sig *Signal, c, st string, info StepInfo, prev []stepAt, n int, now time.Time) {
	if info.MaxRepeat > 0 && n > repeatFactor*info.MaxRepeat+repeatSlack {
		sig.add(Medium, ReasonExcessiveRepeat)
	}
	if len(prev) == 0 || prev[0].step == st {
		return
	}
	p0, ok := s.prob(c, prev[0].step, st)
	switch {
	case !ok: // passo anterior sem saídas suficientes no modelo: nada a dizer
	case p0 >= rareBelow:
		if e := s.m.Classes[c][prev[0].step].Next[st]; e.FastMs > 0 && 2*now.Sub(prev[0].at).Milliseconds() < int64(e.FastMs) {
			sig.add(Low, ReasonTooFast)
		}
	default:
		for _, q := range prev[1:] {
			if p, ok := s.prob(c, q.step, st); ok && p >= rareBelow {
				sig.Uncertain = true
				return
			}
		}
		sig.add(Low, ReasonRareTransition)
	}
}

// prob é a probabilidade suavizada de st vir logo depois de from. ok=false quando from tem menos saídas do que
// o suporte mínimo do modelo, ou tão poucas que nem uma transição nunca vista ficaria abaixo de rareBelow.
func (s *Scorer) prob(c, from, st string) (float64, bool) {
	o, ok := s.out[c][from]
	if !ok || o.total == 0 || o.total < s.m.MinSupport {
		return 0, false
	}
	k := float64(o.distinct + 1)
	unseen := smoothing / (float64(o.total) + smoothing*k)
	if unseen >= rareBelow {
		return 0, false
	}
	return (float64(s.m.Classes[c][from].Next[st].Count) + smoothing) / (float64(o.total) + smoothing*k), true
}

func (s *Scorer) seenAny(ks, steps []string, now time.Time) bool {
	for _, k := range ks {
		sh := s.shard(k)
		sh.mu.Lock()
		found := false
		for _, q := range steps {
			if sh.tr.has(k, q, now) {
				found = true
				break
			}
		}
		sh.mu.Unlock()
		if found {
			return true
		}
	}
	return false
}

// Keys devolve as chaves de histórico em memória (sessões e origens), para diagnóstico e testes.
func (s *Scorer) Keys() []string {
	var out []string
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		for k := range sh.tr.byKey {
			out = append(out, k)
		}
		sh.mu.Unlock()
	}
	return out
}
