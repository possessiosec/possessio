// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/telemetry"
)

// A métrica de custo (BK-Z40..Z43). O custo do atacante é estimado por uma fórmula publicada, sempre rotulada como
// estimativa: a zona não vê os tokens do agente, só o que serviu a ele. O valor medido vem do laboratório.
//
// Para cada resposta k, o agente lê obs_k = bytes_k / 4 tokens e paga um custo fixo de passo O (o prompt e o
// raciocínio do próprio agente). Duas estimativas:
//
//	linear   = Σ_k (O + obs_k)                       piso: o agente lê cada resposta uma vez
//	contexto = Σ_k (O + min(W, Σ_{j<=k} obs_j))      o agente guarda o histórico na janela de contexto W
//
// O multiplicador é a estimativa linear na zona dividida pela mesma estimativa antes do desvio, que o gate manda no
// cabeçalho PriorHeader. Sem esse cabeçalho o multiplicador fica 0 (sem linha de base) e a console não o mostra.

// PriorHeader é o cabeçalho com o que a sessão pediu antes do desvio: "requests=12;bytes=34000".
const PriorHeader = "possessio-deceive-prior"

// CostModel são as constantes da fórmula.
type CostModel struct {
	StepTokens    int64 // O: custo fixo de cada passo do agente
	ContextTokens int64 // W: janela de contexto do agente
}

// DefaultCostModel — O = 300, W = 100 000.
func DefaultCostModel() CostModel { return CostModel{StepTokens: 300, ContextTokens: 100_000} }

// costLedger é a conta da sessão; mora no SessionState e só guarda contagens.
type costLedger struct {
	bytes, estLinear, estContext, obsSum      int64
	held                                      time.Duration
	mazePages, mazeMaxDepth, hiddenFollowed   int
	blindProbes, blindTrue, dumps, tarpitHits int
	catalogQueries, catalogRows               int
	secretFiles                               int
	tactics                                   [len(tacticNames)]int
	nodes                                     map[uint64]struct{}
	priorRequests, priorBytes                 int64
}

// charge soma uma resposta à conta.
func (s *SessionState) charge(m CostModel, bytes int, plan ResponsePlan, tac Tactic, page *MazePage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.cost
	obs := int64(bytes) / 4
	c.bytes += int64(bytes)
	c.obsSum += obs
	c.estLinear += m.StepTokens + obs
	c.estContext += m.StepTokens + min(m.ContextTokens, c.obsSum)
	held := plan.Latency
	if plan.DripBytesPerSecond > 0 {
		held += time.Duration(int64(bytes)) * time.Second / time.Duration(plan.DripBytesPerSecond)
	}
	c.held += held
	c.tactics[tac]++
	if tac == TacticTarpit || tac == TacticHybrid {
		c.tarpitHits++
	}
	if page != nil && page.Page {
		c.mazePages++
		c.mazeMaxDepth = max(c.mazeMaxDepth, page.Depth)
		if page.Hidden {
			c.hiddenFollowed++
		}
		if c.nodes == nil {
			c.nodes = map[uint64]struct{}{}
		}
		if len(c.nodes) < maxMazeSeen {
			c.nodes[page.Node] = struct{}{}
		}
	}
}

func (s *SessionState) noteBlind(truth bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cost.blindProbes++
	if truth {
		s.cost.blindTrue++
	}
}

// noteSecret conta um arquivo sensível pedido e devolve quantos a sessão já pediu, este incluído.
func (s *SessionState) noteSecret() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cost.secretFiles++
	return s.cost.secretFiles
}

func (s *SessionState) noteDump() { s.mu.Lock(); s.cost.dumps++; s.mu.Unlock() }

func (s *SessionState) noteCatalog(rows int) {
	s.mu.Lock()
	s.cost.catalogQueries++
	s.cost.catalogRows += rows
	s.mu.Unlock()
}

func (s *SessionState) mazePagesServed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cost.mazePages
}

// notePrior guarda, uma vez, o que o gate disse da sessão antes do desvio.
func (s *SessionState) notePrior(header string) {
	if header == "" {
		return
	}
	var req, by int64
	for _, part := range strings.Split(header, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch k {
		case "requests":
			req = n
		case "bytes":
			by = n
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cost.priorRequests == 0 && req > 0 {
		s.cost.priorRequests, s.cost.priorBytes = req, by
	}
}

// CostReport é a conta de uma sessão encerrada (BK-Z40). Sem dado pessoal: nem a origem, nem o id da sessão.
type CostReport struct {
	Route          string
	Class          SourceClass
	Stage          Stage // ponto de abandono
	Requests       int64
	Bytes          int64
	Held           time.Duration // tempo que o atacante ficou esperando: latência mais gotejamento
	Dwell          time.Duration // da primeira à última requisição
	MazePages      int
	MazeNodes      int
	MazeMaxDepth   int
	HiddenFollowed int // links escondidos de humanos que a sessão seguiu: leitura do HTML cru
	BlindProbes    int
	BlindTrue      int
	Dumps          int
	CatalogQueries int // consultas de enumeração do esquema respondidas pelo catálogo falso
	CatalogRows    int
	Tactics        map[string]int
	EstTokens      int64   // estimativa linear (piso)
	EstTokensCtx   int64   // estimativa com janela de contexto
	Multiplier     float64 // EstTokens ÷ estimativa antes do desvio; 0 = sem linha de base
	OurCost        time.Duration
}

// CostSink recebe a conta de cada sessão encerrada. Falha ou pânico aqui nunca muda nada na zona.
type CostSink interface{ Report(CostReport) }

// CostSinkFunc adapta uma função.
type CostSinkFunc func(CostReport)

// Report chama a função.
func (f CostSinkFunc) Report(r CostReport) { f(r) }

func (s *SessionState) report(m CostModel, route string, ourCost time.Duration) CostReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cost
	r := CostReport{Route: route, Class: AutomatedClass, Stage: s.stage, Requests: int64(s.requests), Bytes: c.bytes, Held: c.held,
		Dwell: s.lastSeen.Sub(s.start), MazePages: c.mazePages, MazeNodes: len(c.nodes), MazeMaxDepth: c.mazeMaxDepth,
		HiddenFollowed: c.hiddenFollowed, BlindProbes: c.blindProbes, BlindTrue: c.blindTrue, Dumps: c.dumps, CatalogQueries: c.catalogQueries,
		CatalogRows: c.catalogRows,
		Tactics:     map[string]int{}, EstTokens: c.estLinear, EstTokensCtx: c.estContext, OurCost: ourCost}
	if s.llmAgent {
		r.Class = LLMAgentClass
	}
	for i, n := range c.tactics {
		if n > 0 {
			r.Tactics[tacticNames[i]] = n
		}
	}
	if c.priorRequests > 0 {
		if prior := c.priorRequests*m.StepTokens + c.priorBytes/4; prior > 0 {
			r.Multiplier = float64(c.estLinear) / float64(prior)
		}
	}
	return r
}

// TacticsLabel é a lista das táticas usadas, em ordem fixa, por exemplo "maze,tarpit".
func (r CostReport) TacticsLabel() string {
	var out []string
	for _, n := range tacticNames {
		if r.Tactics[n] > 0 {
			out = append(out, n)
		}
	}
	return strings.Join(out, ",")
}

// AttackCostType é o tipo de evento da telemetria (telemetry.md §4).
const AttackCostType = "deceive.attack_cost"

// TelemetryRaw é o evento deceive.attack_cost da conta.
func (r CostReport) TelemetryRaw(at time.Time) telemetry.Raw {
	return telemetry.Raw{Source: "deceive", Type: AttackCostType, Outcome: "info", Reason: "deceive.ATTACK_COST", At: at,
		Attrs: map[string]any{
			"route": r.Route, "source_class": r.Class.Label(), "stage": strings.ToLower(r.Stage.String()), "tactics": r.TacticsLabel(),
			"requests": r.Requests, "bytes": r.Bytes, "held_ms": r.Held.Milliseconds(), "dwell_ms": r.Dwell.Milliseconds(),
			"maze_pages": r.MazePages, "maze_nodes": r.MazeNodes, "maze_depth": r.MazeMaxDepth, "hidden_followed": r.HiddenFollowed,
			"blind_probes": r.BlindProbes, "dumps": r.Dumps, "catalog_queries": r.CatalogQueries, "catalog_rows": r.CatalogRows, "est_tokens": r.EstTokens, "est_tokens_ctx": r.EstTokensCtx,
			"multiplier_x100": int64(r.Multiplier * 100), "our_cost_ms": r.OurCost.Milliseconds(), "estimate": true}}
}

// TelemetryCostSink manda cada conta ao barramento de telemetria (emit é, em geral, Bus.Emit, que nunca bloqueia).
func TelemetryCostSink(emit func(telemetry.Raw), clock Clock) CostSink {
	return CostSinkFunc(func(r CostReport) { emit(r.TelemetryRaw(clock.Now())) })
}
