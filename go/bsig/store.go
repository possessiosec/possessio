// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package bsig

import (
	"crypto/ecdsa"
	"errors"
	"sync"
	"time"
)

// Key é a chave pública registrada por um navegador (BK-BS20). A privada nunca sai do navegador: foi criada não
// exportável no WebCrypto e só existe dentro do IndexedDB da origem.
type Key struct {
	ID       string // thumbprint RFC 7638 do JWK público
	Pub      *ecdsa.PublicKey
	Origin   string // origem em que foi registrada; a chave só assina pedidos para ela (BK-BS22)
	Created  time.Time
	LastSeen time.Time
}

// Store guarda chaves, vínculos de sessão e desafios de registro. Implementações compartilhadas entre réplicas
// do gate precisam de escrita atômica em Consume e SetLinkIfAbsent.
type Store interface {
	PutKey(k Key) error
	Key(id string) (*Key, error) // nil, nil se não existe ou venceu
	TouchKey(id string, at time.Time) error
	// Link devolve a chave vinculada ao cookie de sessão (ref é o hash do cookie, nunca o cookie).
	Link(ref string) (string, error)
	// SetLinkIfAbsent vincula ref a keyID se ainda não houver vínculo; devolve o vínculo que ficou.
	SetLinkIfAbsent(ref, keyID string, ttl time.Duration) (string, error)
	TouchLink(ref string, ttl time.Duration) error
	PutChallenge(nonce string, ttl time.Duration) error
	ConsumeChallenge(nonce string) (bool, error)
}

// ErrFull diz que o armazenamento em memória chegou ao teto (BK-BS24) e recusa novas entradas até expirar alguma.
var ErrFull = errors.New("bsig: armazenamento cheio")

type expiring struct {
	v   string
	exp time.Time
}

// MemoryStore é o Store de um nó só (laboratório, réplica única ou sessões presas por afinidade).
type MemoryStore struct {
	mu         sync.Mutex
	clock      func() time.Time
	keyTTL     time.Duration
	max        int
	keys       map[string]*Key
	links      map[string]expiring
	challenges map[string]time.Time
}

// NewMemoryStore com teto de max entradas por tabela (padrão 100 000) e chaves que vencem após keyTTL sem uso.
func NewMemoryStore(clock func() time.Time, keyTTL time.Duration, max int) *MemoryStore {
	if max <= 0 {
		max = 100_000
	}
	if keyTTL <= 0 {
		keyTTL = 30 * 24 * time.Hour
	}
	return &MemoryStore{clock: clock, keyTTL: keyTTL, max: max, keys: map[string]*Key{}, links: map[string]expiring{},
		challenges: map[string]time.Time{}}
}

func (m *MemoryStore) sweep(now time.Time) {
	for id, k := range m.keys {
		if now.Sub(k.LastSeen) > m.keyTTL {
			delete(m.keys, id)
		}
	}
	for r, l := range m.links {
		if now.After(l.exp) {
			delete(m.links, r)
		}
	}
	for n, exp := range m.challenges {
		if now.After(exp) {
			delete(m.challenges, n)
		}
	}
}

// PutKey grava (ou regrava) a chave.
func (m *MemoryStore) PutKey(k Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.keys[k.ID]; !ok && len(m.keys) >= m.max {
		m.sweep(m.clock())
		if len(m.keys) >= m.max {
			return ErrFull
		}
	}
	c := k
	m.keys[k.ID] = &c
	return nil
}

// Key devolve a chave, ou nil se não existe ou venceu.
func (m *MemoryStore) Key(id string) (*Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[id]
	if !ok {
		return nil, nil
	}
	if m.clock().Sub(k.LastSeen) > m.keyTTL {
		delete(m.keys, id)
		return nil, nil
	}
	c := *k
	return &c, nil
}

// TouchKey marca o uso.
func (m *MemoryStore) TouchKey(id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if k, ok := m.keys[id]; ok {
		k.LastSeen = at
	}
	return nil
}

// Link devolve o vínculo vigente.
func (m *MemoryStore) Link(ref string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.links[ref]
	if !ok || m.clock().After(l.exp) {
		return "", nil
	}
	return l.v, nil
}

// SetLinkIfAbsent é atômico: o primeiro vínculo fica.
func (m *MemoryStore) SetLinkIfAbsent(ref, keyID string, ttl time.Duration) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	if l, ok := m.links[ref]; ok && !now.After(l.exp) {
		return l.v, nil
	}
	if len(m.links) >= m.max {
		m.sweep(now)
		if len(m.links) >= m.max {
			return "", ErrFull
		}
	}
	m.links[ref] = expiring{v: keyID, exp: now.Add(ttl)}
	return keyID, nil
}

// TouchLink estende o vínculo.
func (m *MemoryStore) TouchLink(ref string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.links[ref]; ok {
		l.exp = m.clock().Add(ttl)
		m.links[ref] = l
	}
	return nil
}

// PutChallenge guarda um desafio de registro.
func (m *MemoryStore) PutChallenge(nonce string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	if len(m.challenges) >= m.max {
		m.sweep(now)
		if len(m.challenges) >= m.max {
			return ErrFull
		}
	}
	m.challenges[nonce] = now.Add(ttl)
	return nil
}

// ConsumeChallenge remove o desafio; true só na primeira vez e dentro do prazo.
func (m *MemoryStore) ConsumeChallenge(nonce string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.challenges[nonce]
	delete(m.challenges, nonce)
	return ok && !m.clock().After(exp), nil
}
