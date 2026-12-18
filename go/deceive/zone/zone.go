// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/deceive"
	"possessiosec.com/possessio/go/deceive/schema"
)

// ZoneRequest é a requisição desviada, como o gate a entrega à zona. Nenhum campo leva o token, a proof ou a
// origem real. SessionID é o id opaco do gate (Verdict.Session); Source é a chave opaca da origem, só para os
// limites por origem; Signal é o sinal que causou o desvio.
type ZoneRequest struct {
	SessionID, Source, JA4, Signal, Method, PathAndQuery string
	Accept                                               string // cabeçalho Accept: HTML ou JSON no labirinto
	Prior                                                string // PriorHeader do gate, para o multiplicador de custo
	// UserAgent vira só o rótulo de uma família fechada (BK-AID02); Decoy é o DecoyHeader cru; Body é lido só para
	// achar valor mascarado (BK-AID03) e não fica guardado na zona.
	UserAgent, Decoy string
	Body             []byte
}

// Handled é a resposta e o plano (latência, gotejamento, fechamento) de uma requisição desviada.
type Handled struct {
	Response FakeResponse
	Plan     ResponsePlan
}

var closedBody = []byte(`{"error":"temporarily_unavailable"}`)

// Zone é a zona de deception montada: sessões efêmeras, política de fases, respostas do esquema, métricas e
// indicadores. Não abre conexão de saída: o único destino externo é o IndicatorSink.
type Zone struct {
	policy     *StagePolicy
	responder  *Responder
	sessions   *SessionStore
	metrics    *Metrics
	indicators IndicatorSink
	clock      Clock
	route      string

	mu        sync.Mutex
	cpu       map[string]time.Duration
	lastSweep time.Time

	// atoleiro (S-0036): opcionais, ligados pelo implantador
	maze      *Maze
	key       []byte
	tactics   *Tactics
	costSink  CostSink
	costModel CostModel
	secrets   *Secrets // arquivos sensíveis falsos (BK-TRAP13); nil = desligado
	squeeze   *Squeeze // bomba de compressão só no transporte (BK-TRAP22); nil = desligado

	// admissão (zone/admission.go): nil = sem expulsão
	admit      *ZoneAdmission
	expelFn    func(session string, reason deceive.ExpelReason)
	wallMinute time.Time
	wallWindow time.Duration
}

// EnableMaze liga o labirinto (BK-Z33). nil desliga.
func (z *Zone) EnableMaze(m *Maze) { z.maze = m }

// EnableTactics liga a alternância de táticas (BK-Z30, BK-Z38a..c). nil desliga.
func (z *Zone) EnableTactics(t *Tactics) {
	if t != nil {
		t.vocabMu.Lock()
		if t.flavor == nil {
			if z.maze != nil {
				t.flavor = z.maze.f
			} else {
				t.flavor = NewFlavor(z.key, HarvestInput{Schema: z.responder.schema})
			}
		}
		t.vocabMu.Unlock()
	}
	z.tactics = t
}

// EnableSqueeze liga a bomba de compressão só no transporte (BK-TRAP22). nil desliga. Aplicada no transporte pelo
// servidor da zona, só a quem anuncia gzip.
func (z *Zone) EnableSqueeze(s *Squeeze) { z.squeeze = s }

// Squeeze devolve a bomba de transporte ligada (nil se desligada); o servidor a usa no transporte.
func (z *Zone) Squeeze() *Squeeze { return z.squeeze }

// EnableSecrets liga os arquivos sensíveis falsos (BK-TRAP13..TRAP19). nil desliga. Os canaries dos arquivos saem
// do emissor dado; para o uso de volta ser atribuído, use o mesmo emissor nas táticas.
func (z *Zone) EnableSecrets(s *Secrets) { z.secrets = s }

// SetCostSink liga a conta de custo por sessão encerrada (BK-Z40) e o modelo da estimativa.
func (z *Zone) SetCostSink(s CostSink, m CostModel) { z.costSink, z.costModel = s, m }

// NewZone monta a zona; llm pode ser nil. Limiares ou faixas inválidos entram em pânico.
func NewZone(sc *schema.LearnedSchema, key []byte, th StageThresholds, ranges ReservedRanges, llm TextSource, breaker *CostBreaker,
	metrics *Metrics, sink IndicatorSink, clock Clock, route string) *Zone {
	return &Zone{
		key:        append([]byte(nil), key...),
		policy:     NewStagePolicy(th),
		responder:  NewResponder(sc, NewSyntheticData(ranges, NewCanaryMint(key)), NewZoneText(llm, breaker), NewAgentDetector(key)),
		sessions:   NewSessionStore(th.MaxSession, th.Idle, 100_000, clock),
		metrics:    metrics,
		indicators: sink,
		clock:      clock,
		route:      route,
		cpu:        map[string]time.Duration{},
		lastSweep:  clock.Now(),
		costModel:  DefaultCostModel(),
	}
}

// Handle responde uma requisição desviada. O custo medido é o tempo de parede do tratamento (o Go não expõe CPU
// por goroutine); é um teto do custo real.
func (z *Zone) Handle(req ZoneRequest) Handled {
	began := time.Now()
	now := z.clock.Now()
	z.sweepIfDue(now)
	if z.admit != nil && !z.sessions.Has(req.SessionID) && z.full(now) {
		z.expel(req.SessionID, deceive.ExpelFull)
		return Handled{Response: FakeResponse{Status: 503, Headers: map[string]string{"content-type": "application/json", "connection": "close"},
			Body: append([]byte(nil), closedBody...)}, Plan: ResponsePlan{Stage: Release, Close: true}}
	}
	s := z.sessions.Open(req.SessionID, req.Source)
	interval := now.Sub(s.LastSeen()).Milliseconds()
	path := req.PathAndQuery
	template := schema.Normalize(strings.SplitN(path, "?", 2)[0])
	follows := strings.Contains(path, "page=") || strings.Contains(path, "cursor=") || strings.Contains(template, "{id}")
	s.notePrior(req.Prior)
	plan := z.policy.Plan(s, RequestSignals{FollowsLink: follows}, now)
	// no labirinto o atacante paga o passeio: lá a regra de quem parou de ensinar não vale (o teto de páginas e a
	// duração máxima da sessão limitam o nosso lado)
	inMaze := z.maze != nil && z.maze.Owns(strings.SplitN(path, "?", 2)[0])
	// o despejo de um .git pede dezenas de objetos com a mesma forma: também paga o passeio (teto de arquivos)
	secret := z.secrets != nil && ClassifySecret(path) != SecretNone
	if z.admit != nil && !plan.Close && !inMaze && !secret && s.stale(req.Method+" "+template+" "+paramNames(path), now, *z.admit) {
		plan = ResponsePlan{Stage: Release, Close: true}
		z.expel(s.ID(), deceive.ExpelStale)
	}
	var r FakeResponse
	if plan.Close {
		r = FakeResponse{Status: 503, Headers: map[string]string{"content-type": "application/json", "connection": "close"},
			Body: append([]byte(nil), closedBody...)}
	} else {
		var tac Tactic
		var page *MazePage
		r, plan, tac, page = z.respond(s, req, path, plan, now)
		s.served(int64(len(r.Body)), z.policy.Thresholds().MaxCharsPerSession)
		s.charge(z.costModel, len(r.Body), plan, tac, page)
	}
	ind := Indicator{At: now, Session: s.ID(), JA4: req.JA4, Technique: req.Signal, Path: template, IntervalMs: interval,
		Tool: toolFamily(req.UserAgent), SecretMask: secretMasked(path, req.Body)}
	if secret && ind.Technique == "" {
		ind.Technique = "secret_file:" + ClassifySecret(path).String()
	}
	if aiVendors[ind.Tool] {
		s.MarkLLMAgent() // agente de IA declarado (BK-AID02)
	}
	if d, ok := ParseDecoy(req.Decoy); ok {
		ind.Decoy, ind.DecoySame = d.Kind, &d.Same
	}
	ind.SourceClass = classOf(s)
	z.emit(ind)
	z.mu.Lock()
	z.cpu[s.ID()] += time.Since(began)
	z.wallWindow += time.Since(began)
	z.mu.Unlock()
	if plan.Close {
		z.sessions.Close(s.ID())
		z.sweepIfDue(now.Add(24 * time.Hour))
	}
	return Handled{Response: r, Plan: plan}
}

func (z *Zone) emit(i Indicator) {
	defer func() { _ = recover() }() // a telemetria nunca derruba a resposta
	z.indicators.Emit(i)
}

func (z *Zone) sweepIfDue(now time.Time) {
	z.mu.Lock()
	if now.Sub(z.lastSweep) < 10*time.Second {
		z.mu.Unlock()
		return
	}
	if c := z.clock.Now(); now.After(c) {
		z.lastSweep = c
	} else {
		z.lastSweep = now
	}
	z.mu.Unlock()
	for _, s := range z.sessions.Sweep() {
		z.mu.Lock()
		cpu := z.cpu[s.ID()]
		delete(z.cpu, s.ID())
		z.mu.Unlock()
		z.metrics.SessionEnded(z.route, classOf(s), s.LastSeen().Sub(s.Start()), int64(s.Requests()), s.Depth(), s.CharsServed(), s.Stage(), cpu)
		z.reportCost(s, cpu)
	}
}

func classOf(s *SessionState) SourceClass {
	if s.LLMAgent() {
		return LLMAgentClass
	}
	return AutomatedClass
}

// respond escolhe a tática e monta a resposta. Sem táticas e sem labirinto, é o respondedor de sempre.
func (z *Zone) respond(s *SessionState, req ZoneRequest, path string, plan ResponsePlan, now time.Time) (FakeResponse, ResponsePlan, Tactic, *MazePage) {
	bare, _, _ := strings.Cut(path, "?")
	if z.secrets != nil {
		if kind := ClassifySecret(bare); kind != SecretNone {
			left := z.policy.Thresholds().MaxCharsPerSession - s.CharsServed()
			n := s.noteSecret()
			if n > z.secrets.cfg.MaxFilesPerSession {
				sp := plan
				sp.Latency, sp.DripBytesPerSecond, sp.ErrorStatus, sp.RetryAfter = max(plan.Latency, z.secrets.cfg.Latency), 0, 0, 0
				return gitNotFound(), sp, TacticSecret, nil
			}
			r, sp := z.secrets.Serve(s.ID(), bare, kind, n, left)
			sp.Latency = max(sp.Latency, plan.Latency)
			return r, sp, TacticSecret, nil
		}
	}
	mazeOn := z.maze != nil && z.maze.Available()
	tac := TacticPlain
	var p probe
	if z.tactics != nil {
		var mz *Maze
		if mazeOn {
			mz = z.maze
		}
		p = inspect(path, req.Body, req.Signal, mz)
		tac = z.tactics.choose(s, p, plan.Stage, now)
	}
	n := s.Requests()
	switch tac {
	case TacticBlind:
		bp, truth := z.tactics.blindPlan(s, p, plan)
		s.noteBlind(truth)
		r := z.responder.Respond(s, req.Method, path, ResponsePlan{Stage: plan.Stage})
		return z.entry(s, r, mazeOn), bp, tac, nil
	case TacticDump:
		r := seeded(s.ID(), "dump-wait", strconv.Itoa(n))
		dp := plan
		dp.ErrorStatus, dp.RetryAfter, dp.TextChars = 0, 0, 0
		dp.Latency = max(plan.Latency, z.tactics.cfg.DumpLatency+time.Duration(r.intn(3000))*time.Millisecond)
		dp.DripBytesPerSecond = z.tactics.cfg.DripBytesPerSec
		s.noteDump()
		left := z.policy.Thresholds().MaxCharsPerSession - s.CharsServed()
		return z.tactics.dump(s, p, int(min(left, int64(z.tactics.cfg.DumpMaxBytes)))), dp, tac, nil
	case TacticCatalog:
		left := z.policy.Thresholds().MaxCharsPerSession - s.CharsServed()
		r, rows := z.tactics.catalog(s, p, int(min(left, int64(z.tactics.cfg.DumpMaxBytes))))
		cp := plan
		cp.ErrorStatus, cp.RetryAfter, cp.TextChars = 0, 0, 0
		cp.Latency = max(plan.Latency, z.tactics.catalogWait(s, p, rows))
		cp.DripBytesPerSecond = z.tactics.cfg.DripBytesPerSec
		s.noteCatalog(rows)
		return r, cp, tac, nil
	case TacticTarpit, TacticHybrid:
		plan = z.tactics.loadPlan(s, plan, n)
	case TacticMaze:
		// rápido e rico: o labirinto gasta tokens, não tempo
		plan.Latency = min(plan.Latency, 2*z.policy.Thresholds().BaseLatency)
		plan.DripBytesPerSecond, plan.ErrorStatus, plan.RetryAfter = 0, 0, 0
	}
	if mazeOn && z.maze.Owns(bare) && plan.ErrorStatus == 0 {
		if s.mazePagesServed() >= z.maze.Config().MaxPagesPerSession {
			return z.maze.notFound(s.ID(), false), plan, tac, nil
		}
		pg := z.maze.Serve(s.ID(), bare, wantsHTML(req.Accept), plan.TextChars)
		return pg.Response, plan, tac, &pg
	}
	r := z.responder.Respond(s, req.Method, path, plan)
	if r.Status == 404 && mazeOn && wantsHTML(req.Accept) {
		r = z.maze.notFound(s.ID(), true)
	}
	return z.entry(s, r, mazeOn), plan, tac, nil
}

// entry anuncia o labirinto no cabeçalho Link: invisível na tela, lido por quem automatiza (BK-Z38).
func (z *Zone) entry(s *SessionState, r FakeResponse, mazeOn bool) FakeResponse {
	if mazeOn && z.maze.Config().EntryLinkHeader {
		r.Headers["link"] = "<" + z.maze.EntryPath(s.ID()) + `>; rel="help"`
	}
	return r
}

func wantsHTML(accept string) bool { return strings.Contains(strings.ToLower(accept), "text/html") }

// reportCost entrega a conta da sessão às métricas e ao destino de custo; nada daqui volta para a zona.
func (z *Zone) reportCost(s *SessionState, cpu time.Duration) {
	defer func() { _ = recover() }()
	rep := s.report(z.costModel, z.route, cpu)
	z.metrics.CostEnded(rep)
	if z.costSink != nil {
		z.costSink.Report(rep)
	}
}
