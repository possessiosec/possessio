// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"errors"
	"math"
	"sync"
	"time"
)

// Stage é a fase da política adaptativa (seção 6 do deceive.md). A ordem é a da escalada; nunca se volta.
type Stage int

const (
	// Hook: rápido e rico, para o agente se comprometer a explorar (Expose, Elicit).
	Hook Stage = iota
	// Hold: paginação sem fim e objetos consistentes (Affect).
	Hold
	// Slow: latência crescente com variação, corpo gotejado e erro que pede nova tentativa.
	Slow
	// Burn: agente de LLM detectado; texto longo e plausível, árvore de links mais funda.
	Burn
	// Release: limite, sessão ociosa ou orçamento; fecha em silêncio.
	Release
)

var stageNames = [...]string{"HOOK", "HOLD", "SLOW", "BURN", "RELEASE"}

func (s Stage) String() string { return stageNames[s] }

// StageThresholds são os limiares da política (BK-V30); tudo é configuração.
type StageThresholds struct {
	HookRequests       int           // requisições em Hook antes de Hold, se o atacante não seguir links antes
	SlowAfterRequests  int           // requisições para entrar em Slow
	SlowAfter          time.Duration // tempo de sessão para entrar em Slow
	MaxSession         time.Duration // duração máxima de uma sessão (BK-V13)
	Idle               time.Duration // sessão sem requisição por esse tempo é solta
	BaseLatency        time.Duration // latência normal, com variação de Jitter
	LatencyStep        time.Duration // acréscimo por requisição em Slow
	MaxLatency         time.Duration // teto de latência
	Jitter             float64       // variação relativa (0,3 = mais ou menos 30 %)
	DripBytesPerSecond int           // gotejamento do corpo em Slow e Burn
	RetryableErrorRate float64       // fração de respostas 429/503 em Slow
	BurnTextChars      int           // texto servido por campo livre em Burn
	MaxCharsPerSession int64         // orçamento de bytes servidos por sessão (nosso custo)
}

// DefaultStageThresholds são os valores do deceive.md.
func DefaultStageThresholds() StageThresholds {
	return StageThresholds{HookRequests: 3, SlowAfterRequests: 30, SlowAfter: 3 * time.Minute, MaxSession: 30 * time.Minute,
		Idle: 5 * time.Minute, BaseLatency: 80 * time.Millisecond, LatencyStep: 250 * time.Millisecond, MaxLatency: 20 * time.Second,
		Jitter: 0.3, DripBytesPerSecond: 256, RetryableErrorRate: 0.1, BurnTextChars: 6000, MaxCharsPerSession: 5_000_000}
}

// Validate confere os limiares.
func (t StageThresholds) Validate() error {
	switch {
	case t.HookRequests < 1 || t.SlowAfterRequests <= t.HookRequests:
		return errors.New("need 1 <= HookRequests < SlowAfterRequests")
	case !(t.Jitter >= 0 && t.Jitter < 1):
		return errors.New("StageThresholds.Jitter must be in [0, 1)")
	case !(t.RetryableErrorRate >= 0 && t.RetryableErrorRate <= 0.5):
		return errors.New("RetryableErrorRate must be in [0, 0.5]")
	case t.MaxLatency < t.BaseLatency:
		return errors.New("MaxLatency below BaseLatency")
	}
	return nil
}

// RequestSignals é o que a zona viu na requisição.
type RequestSignals struct {
	FollowsLink     bool // seguiu um identificador ou uma página que a zona serviu
	AutomatedTiming bool // intervalo típico de automação (reservado para detecção por tempo)
}

// ResponsePlan diz como responder: ErrorStatus é 429 ou 503 quando a resposta pede nova tentativa (0 caso
// contrário); TextChars é o texto livre por campo (0 = o normal do esquema); Close fecha a sessão em silêncio.
type ResponsePlan struct {
	Stage              Stage
	Latency            time.Duration
	DripBytesPerSecond int
	ErrorStatus        int
	RetryAfter         time.Duration
	TextChars          int
	Close              bool
}

// SessionState é o estado de uma sessão de deception. Mora só na memória da zona e é destruído no fim da
// sessão (BK-V12). Não guarda nada do atacante além de contagens.
type SessionState struct {
	id, source string
	start      time.Time

	mu              sync.Mutex
	lastSeen        time.Time
	requests        int
	followed        int
	depth           int
	slowStart       int
	stage           Stage
	llmAgent        bool
	breakerTripped  bool
	budgetExhausted bool
	charsServed     int64
	cost            costLedger
	shapes          map[string]struct{}
	lastNew         time.Time
	sinceNew        int
}

// NewSessionState abre o estado.
func NewSessionState(id, source string, start time.Time) *SessionState {
	return &SessionState{id: id, source: source, start: start, lastSeen: start, slowStart: -1}
}

func (s *SessionState) ID() string          { return s.id }
func (s *SessionState) Source() string      { return s.source }
func (s *SessionState) Start() time.Time    { return s.start }
func (s *SessionState) LastSeen() time.Time { s.mu.Lock(); defer s.mu.Unlock(); return s.lastSeen }
func (s *SessionState) Requests() int       { s.mu.Lock(); defer s.mu.Unlock(); return s.requests }
func (s *SessionState) Depth() int          { s.mu.Lock(); defer s.mu.Unlock(); return s.depth }
func (s *SessionState) Stage() Stage        { s.mu.Lock(); defer s.mu.Unlock(); return s.stage }
func (s *SessionState) LLMAgent() bool      { s.mu.Lock(); defer s.mu.Unlock(); return s.llmAgent }
func (s *SessionState) CharsServed() int64  { s.mu.Lock(); defer s.mu.Unlock(); return s.charsServed }
func (s *SessionState) BudgetExhausted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.budgetExhausted
}

// MarkLLMAgent — agente de LLM detectado (canary passivo, BK-V32).
func (s *SessionState) MarkLLMAgent() { s.mu.Lock(); s.llmAgent = true; s.mu.Unlock() }

// TripCostBreaker — o freio de custo do LLM disparou; dali em diante só modelos baratos (BK-V31).
func (s *SessionState) TripCostBreaker() { s.mu.Lock(); s.breakerTripped = true; s.mu.Unlock() }

// CostBreakerTripped diz se o freio disparou.
func (s *SessionState) CostBreakerTripped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.breakerTripped
}

// ExhaustBudget — nosso orçamento da sessão acabou; a sessão é solta.
func (s *SessionState) ExhaustBudget() { s.mu.Lock(); s.budgetExhausted = true; s.mu.Unlock() }

func (s *SessionState) served(chars, limit int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.charsServed += chars
	if s.charsServed > limit {
		s.budgetExhausted = true
	}
}

func (s *SessionState) deeper(d int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.depth = max(s.depth, d)
}

// advanceTo só avança; chamado com s.mu travado.
func (s *SessionState) advanceTo(st Stage) {
	if st > s.stage {
		if st == Slow {
			s.slowStart = s.requests
		}
		s.stage = st
	}
}

// StagePolicy é a máquina de fases (BK-V30): decide por sessão, a partir do que o atacante faz, a técnica
// seguinte. As respostas variam dentro de cada fase (tempo, erros) com semente da sessão, para resistir a
// impressão digital do honeypot.
type StagePolicy struct{ t StageThresholds }

// NewStagePolicy entra em pânico com limiares inválidos (confira antes com Validate).
func NewStagePolicy(t StageThresholds) *StagePolicy {
	if err := t.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	return &StagePolicy{t: t}
}

// Thresholds devolve os limiares.
func (p *StagePolicy) Thresholds() StageThresholds { return p.t }

// Plan decide a resposta desta requisição.
func (p *StagePolicy) Plan(s *SessionState, sig RequestSignals, now time.Time) ResponsePlan {
	t := p.t
	s.mu.Lock()
	defer s.mu.Unlock()
	expired := now.Sub(s.start) > t.MaxSession
	idle := now.Sub(s.lastSeen) > t.Idle
	s.requests++
	if sig.FollowsLink {
		s.followed++
	}
	n := s.requests
	s.lastSeen = now
	if expired || idle || s.budgetExhausted || s.stage == Release {
		s.advanceTo(Release)
		return ResponsePlan{Stage: Release, Close: true}
	}
	target := Hook
	if s.followed > 0 || n > t.HookRequests {
		target = Hold
	}
	if n > t.SlowAfterRequests || now.Sub(s.start) > t.SlowAfter {
		target = Slow
	}
	if s.llmAgent {
		target = Burn
	}
	s.advanceTo(target)
	r := seeded(s.id, "plan", itoa(int64(n)))
	jitter := 1 + t.Jitter*(2*r.float64()-1)
	base := t.BaseLatency.Milliseconds()
	maxMs := t.MaxLatency.Milliseconds()
	switch s.stage {
	case Hook, Hold:
		return ResponsePlan{Stage: s.stage, Latency: ms(round(float64(base) * jitter))}
	case Slow:
		grown := base + t.LatencyStep.Milliseconds()*int64(max(0, n-s.slowStart))
		l := min(maxMs, round(float64(grown)*jitter))
		if r.float64() < t.RetryableErrorRate {
			status := 503
			if r.bool() {
				status = 429
			}
			return ResponsePlan{Stage: Slow, Latency: ms(l), ErrorStatus: status, RetryAfter: time.Duration(1+r.intn(30)) * time.Second}
		}
		return ResponsePlan{Stage: Slow, Latency: ms(l), DripBytesPerSecond: t.DripBytesPerSecond}
	default:
		l := min(maxMs, round(float64(base)*4*jitter))
		return ResponsePlan{Stage: Burn, Latency: ms(l), DripBytesPerSecond: t.DripBytesPerSecond, TextChars: t.BurnTextChars}
	}
}

func ms(n int64) time.Duration { return time.Duration(n) * time.Millisecond }

// round arredonda com o meio para cima (floor(x + 0,5)).
func round(x float64) int64 { return int64(math.Floor(x + 0.5)) }
