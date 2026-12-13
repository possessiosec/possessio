// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"sync"
	"time"
)

// TextSource é o gerador caro (um LLM), plugado pelo implantador. Devolve false quando não gerou. A zona não
// fala com a rede: quem implementa a fonte decide como e onde ela roda.
type TextSource interface {
	Generate(session, topic string, chars int) (string, bool)
}

// TextSourceFunc adapta uma função.
type TextSourceFunc func(session, topic string, chars int) (string, bool)

// Generate chama a função.
func (f TextSourceFunc) Generate(session, topic string, chars int) (string, bool) {
	return f(session, topic, chars)
}

// GeneratedText é o texto e de onde ele veio.
type GeneratedText struct {
	Text    string
	FromLLM bool
}

// ZoneText escolhe o gerador de texto (BK-V31) e aplica a regra de conteúdo (BK-V32) a tudo o que vem do caro.
type ZoneText struct {
	llm     TextSource
	breaker *CostBreaker
}

// NewZoneText aceita llm nil (só o gerador barato).
func NewZoneText(llm TextSource, breaker *CostBreaker) *ZoneText {
	return &ZoneText{llm: llm, breaker: breaker}
}

// Text gera o texto: o caro só para agente de LLM e enquanto o freio deixar; o resto, o barato.
func (z *ZoneText) Text(s *SessionState, topic string, chars int) GeneratedText {
	if z.llm != nil && s.LLMAgent() && !s.CostBreakerTripped() {
		if z.breaker.TryConsume(s.ID(), s.Source(), int64(chars)) {
			if t, ok := z.generate(s.ID(), topic, chars); ok && IsSafe(t) {
				return GeneratedText{Text: t, FromLLM: true}
			}
		} else {
			s.TripCostBreaker()
		}
	}
	return GeneratedText{Text: cheapText(s.ID(), topic, chars)}
}

func (z *ZoneText) generate(session, topic string, chars int) (t string, ok bool) {
	defer func() {
		if recover() != nil {
			t, ok = "", false
		}
	}()
	return z.llm.Generate(session, topic, chars)
}

// CostBreaker é o freio de custo do gerador caro (BK-V31, ST-60): orçamento em caracteres por sessão, por origem
// (por dia) e por dia no total. Passou de um, não gera; nada é consumido em parte.
type CostBreaker struct {
	perSession, perSource, perDay int64
	clock                         Clock

	mu       sync.Mutex
	sessions map[string]int64
	sources  map[string]int64
	day      time.Time
	today    int64
}

// NewCostBreaker cria o freio.
func NewCostBreaker(perSession, perSource, perDay int64, clock Clock) *CostBreaker {
	return &CostBreaker{perSession: perSession, perSource: perSource, perDay: perDay, clock: clock,
		sessions: map[string]int64{}, sources: map[string]int64{}}
}

// TryConsume reserva n caracteres, ou nada.
func (b *CostBreaker) TryConsume(session, source string, n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock.Now().UTC().Truncate(24 * time.Hour)
	if !now.Equal(b.day) {
		b.day = now
		b.today = 0
		clear(b.sources)
	}
	s := b.sessions[session] + n
	o := b.sources[source] + n
	d := b.today + n
	if n < 0 || s > b.perSession || o > b.perSource || d > b.perDay {
		return false
	}
	b.sessions[session] = s
	b.sources[source] = o
	b.today = d
	if len(b.sessions) > 1_000_000 {
		clear(b.sessions)
	}
	return true
}
