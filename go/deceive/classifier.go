// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"container/list"
	"errors"
	"sync"
	"time"
)

// Thresholds são os limiares dos sinais que só valem repetidos (BK-V10).
type Thresholds struct {
	InvalidSignatureRepeats int
	Window                  time.Duration
	UnknownRouteThreshold   int
	MaxTrackedSources       int
}

// NewThresholds valida: uma primeira falha nunca desvia.
func NewThresholds(repeats int, window time.Duration, unknownRoutes, maxSources int) (Thresholds, error) {
	switch {
	case repeats < 2:
		return Thresholds{}, errors.New("invalidSignatureRepeats must be at least 2: a first failure is never diverted")
	case unknownRoutes < 2:
		return Thresholds{}, errors.New("unknownRouteThreshold must be at least 2")
	case window <= 0:
		return Thresholds{}, errors.New("window must be positive")
	case maxSources < 1:
		return Thresholds{}, errors.New("maxTrackedSources must be positive")
	}
	return Thresholds{repeats, window, unknownRoutes, maxSources}, nil
}

// DefaultThresholds — 3 assinaturas em 10 min, 20 caminhos inexistentes, 100 mil origens lembradas.
func DefaultThresholds() Thresholds {
	return Thresholds{3, 10 * time.Minute, 20, 100_000}
}

// Classifier classifica a requisição como sinal de alta confiança (BK-V10). Seguro para uso concorrente.
type Classifier struct {
	th    Thresholds
	clock Clock
	mu    sync.Mutex
	lru   *list.List
	byKey map[string]*list.Element
}

type sourceState struct {
	key          string
	invalid      []time.Time
	missingPaths map[string]time.Time
}

// NewClassifier cria o classificador.
func NewClassifier(th Thresholds, clock Clock) *Classifier {
	return &Classifier{th: th, clock: clock, lru: list.New(), byKey: map[string]*list.Element{}}
}

// HighConfidence diz se o evento é sinal de alta confiança.
func (c *Classifier) HighConfidence(e GateEvent) bool {
	switch e.Outcome {
	case JTIReplay, TokenBoundToOtherDevice, CertRevokedWithToken, CertUnknownWithToken, CanaryUsed:
		return true
	case InvalidSignature, UnknownRoute:
	default:
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	cutoff := now.Add(-c.th.Window)
	s := c.state(e.Source)
	if e.Outcome == InvalidSignature {
		kept := s.invalid[:0]
		for _, t := range s.invalid {
			if !t.Before(cutoff) {
				kept = append(kept, t)
			}
		}
		s.invalid = append(kept, now)
		return len(s.invalid) >= c.th.InvalidSignatureRepeats
	}
	for p, t := range s.missingPaths {
		if t.Before(cutoff) {
			delete(s.missingPaths, p)
		}
	}
	if len(s.missingPaths) < 4*c.th.UnknownRouteThreshold || s.missingPaths[e.Path] != (time.Time{}) {
		s.missingPaths[e.Path] = now
	}
	return len(s.missingPaths) >= c.th.UnknownRouteThreshold
}

func (c *Classifier) state(source string) *sourceState {
	if el, ok := c.byKey[source]; ok {
		c.lru.MoveToFront(el)
		return el.Value.(*sourceState)
	}
	s := &sourceState{key: source, missingPaths: map[string]time.Time{}}
	c.byKey[source] = c.lru.PushFront(s)
	for c.lru.Len() > c.th.MaxTrackedSources {
		old := c.lru.Back()
		c.lru.Remove(old)
		delete(c.byKey, old.Value.(*sourceState).key)
	}
	return s
}
