// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ssfrecv

import (
	"sync"
	"time"

	"possessiosec.com/possessio/go/server"
)

// MemoryStore guarda as marcas em memória: um gate só, ou laboratório. Com várias instâncias, use o Redis do gate
// (gate.RedisRevocationStore), senão um sinal entregue a uma instância não vale nas outras (ST-892).
type MemoryStore struct {
	mu    sync.Mutex
	clock server.Clock
	jtis  map[string]time.Time
	cuts  map[string]mark
	state map[string]state
	sess  map[string]time.Time
}

type mark struct {
	at      int64
	expires time.Time
}

type state struct {
	blocked bool
	at      int64
}

// NewMemoryStore monta o armazenamento em memória.
func NewMemoryStore(clock server.Clock) *MemoryStore {
	if clock == nil {
		clock = time.Now
	}
	return &MemoryStore{clock: clock, jtis: map[string]time.Time{}, cuts: map[string]mark{}, state: map[string]state{}, sess: map[string]time.Time{}}
}

func (m *MemoryStore) sweep(now time.Time) {
	if len(m.jtis)+len(m.cuts)+len(m.sess) < 4096 {
		return
	}
	for k, v := range m.jtis {
		if now.After(v) {
			delete(m.jtis, k)
		}
	}
	for k, v := range m.cuts {
		if now.After(v.expires) {
			delete(m.cuts, k)
		}
	}
	for k, v := range m.sess {
		if now.After(v) {
			delete(m.sess, k)
		}
	}
}

// SeenSET diz se o jti já foi gravado e ainda vale.
func (m *MemoryStore) SeenSET(jti string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.jtis[jti]
	return ok && m.clock().Before(exp), nil
}

func (m *MemoryStore) FirstSET(jti string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	m.sweep(now)
	if exp, ok := m.jtis[jti]; ok && now.Before(exp) {
		return false, nil
	}
	m.jtis[jti] = now.Add(ttl)
	return true, nil
}

func (m *MemoryStore) Cut(subject string, at int64, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	if c, ok := m.cuts[subject]; ok && now.Before(c.expires) && c.at >= at {
		return nil
	}
	m.cuts[subject] = mark{at, now.Add(ttl)}
	return nil
}

func (m *MemoryStore) SetBlocked(subject string, blocked bool, at int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.state[subject]; ok && s.at > at {
		return nil
	}
	m.state[subject] = state{blocked, at}
	return nil
}

func (m *MemoryStore) RevokeSession(session string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sess[session] = m.clock().Add(ttl)
	return nil
}

func (m *MemoryStore) Marks(subject, session string) (int64, bool, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	var cut int64
	if c, ok := m.cuts[subject]; ok && now.Before(c.expires) {
		cut = c.at
	}
	srev := false
	if session != "" {
		if exp, ok := m.sess[session]; ok && now.Before(exp) {
			srev = true
		}
	}
	return cut, m.state[subject].blocked, srev, nil
}
