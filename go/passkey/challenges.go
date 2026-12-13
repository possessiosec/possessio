// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Purpose de um desafio WebAuthn (modelo formal Suite/Passkey.lean).
type Purpose int

const (
	Login Purpose = iota + 1
	StepUp
	Register
)

func (p Purpose) String() string {
	switch p {
	case Login:
		return "login"
	case StepUp:
		return "step_up"
	case Register:
		return "register"
	}
	return "unknown"
}

// Outcome é o resultado da entrega de uma asserção.
type Outcome int

const (
	OK Outcome = iota + 1
	Unknown
	Expired
	Replayed
	BadAssertion
	JKTMismatch
	OperationMismatch
	NoUserVerification
)

func (o Outcome) String() string {
	return [...]string{"", "OK", "UNKNOWN", "EXPIRED", "REPLAYED", "BAD_ASSERTION", "JKT_MISMATCH", "OPERATION_MISMATCH", "NO_USER_VERIFICATION"}[o]
}

const (
	// MaxTTL é a validade máxima de um desafio.
	MaxTTL = 5 * time.Minute
	// DefaultTTL é a validade padrão.
	DefaultTTL = 2 * time.Minute
)

// WebAuthnResult é o que o verificador WebAuthn concluiu: asserção válida para o desafio e UV.
type WebAuthnResult struct{ Valid, UserVerified bool }

// Verifier é o verificador WebAuthn do chamador. Recebe uma cópia do desafio guardado, nunca o do cliente.
type Verifier func(storedChallenge []byte) (WebAuthnResult, error)

// StoredChallenge é o desafio guardado. Nem %v nem %+v mostram o desafio (BK-W8).
type StoredChallenge struct {
	ID        string
	Challenge []byte
	Purpose   Purpose
	JKT       string
	OpHash    string
	ExpiresAt time.Time
	Used      bool
}

func (s StoredChallenge) String() string {
	return fmt.Sprintf("StoredChallenge{purpose=%s expiresAt=%s used=%t}", s.Purpose, s.ExpiresAt.Format(time.RFC3339), s.Used)
}

// Format faz %+v e %#v também esconderem o desafio.
func (s StoredChallenge) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }

// Store guarda os desafios. Com mais de uma instância, use armazenamento compartilhado com consumo
// atômico (compare-and-set no Redis, UPDATE ... WHERE used = false no SQL).
type Store interface {
	Put(StoredChallenge) error
	Get(id string) (StoredChallenge, bool)
	// Consume marca como usado; true só para a única chamada que fez a troca.
	Consume(id string) bool
	Remove(id string)
}

// MemoryStore guarda em memória, para uma instância só e para testes.
type MemoryStore struct {
	mu sync.Mutex
	m  map[string]StoredChallenge
}

// NewMemoryStore cria um MemoryStore vazio.
func NewMemoryStore() *MemoryStore { return &MemoryStore{m: map[string]StoredChallenge{}} }

func (s *MemoryStore) Put(c StoredChallenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.Challenge = append([]byte(nil), c.Challenge...)
	s.m[c.ID] = c
	return nil
}

func (s *MemoryStore) Get(id string) (StoredChallenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[id]
	c.Challenge = append([]byte(nil), c.Challenge...)
	return c, ok
}

func (s *MemoryStore) Consume(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[id]
	if !ok || c.Used {
		return false
	}
	c.Used = true
	s.m[id] = c
	return true
}

func (s *MemoryStore) Remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
}

func (s *MemoryStore) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("MemoryStore{size=%d}", len(s.m))
}

// Issued é o desafio emitido: vai para o cliente em Challenge (base64url) e serve de id.
type Issued struct {
	Challenge string
	Purpose   Purpose
	ExpiresAt time.Time
}

func (i Issued) String() string {
	return fmt.Sprintf("Issued{purpose=%s expiresAt=%s}", i.Purpose, i.ExpiresAt.Format(time.RFC3339))
}

// Format faz %+v e %#v também esconderem o desafio.
func (i Issued) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(i.String())) }

// Challenges (BK-W4): desafios WebAuthn presos ao jkt da sessão e, no step-up, ao hash da operação
// (BK-W9). Deliver segue o deliver do modelo formal: já usado → Replayed; asserção recusada pelo
// verificador → BadAssertion sem consumir; depois o desafio é consumido e só então chave, operação
// e verificação do usuário são conferidas.
type Challenges struct {
	store Store
	now   func() time.Time
	ttl   time.Duration
}

// NewChallenges recusa validade fora de (0, 5 min].
func NewChallenges(store Store, now func() time.Time, ttl time.Duration) (*Challenges, error) {
	if store == nil || now == nil {
		return nil, errors.New("passkey: store e relógio são obrigatórios")
	}
	if ttl <= 0 || ttl > MaxTTL {
		return nil, errors.New("passkey: validade fora de (0, 5 min]")
	}
	return &Challenges{store: store, now: now, ttl: ttl}, nil
}

// Issue emite um desafio. jkt é o do proof DPoP validado na requisição que o pediu; opHash
// (OperationHash) é obrigatório no step-up e proibido nos outros propósitos.
func (c *Challenges) Issue(p Purpose, jkt, opHash string) (Issued, error) {
	if p != Login && p != StepUp && p != Register {
		return Issued{}, errors.New("passkey: propósito desconhecido")
	}
	if !isThumbprint(jkt) {
		return Issued{}, errors.New("passkey: jkt fora do formato")
	}
	if (p == StepUp) != (opHash != "") {
		return Issued{}, errors.New("passkey: hash da operação só e sempre no step-up")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Issued{}, err
	}
	id := b64u.EncodeToString(raw)
	exp := c.now().Add(c.ttl)
	if err := c.store.Put(StoredChallenge{ID: id, Challenge: raw, Purpose: p, JKT: jkt, OpHash: opHash, ExpiresAt: exp}); err != nil {
		return Issued{}, err
	}
	return Issued{Challenge: id, Purpose: p, ExpiresAt: exp}, nil
}

// Deliver entrega a asserção do desafio. proofJKT é o jkt do proof DPoP validado que a acompanha
// ("" sem proof); opHash é o da operação que o servidor vai executar agora ("" fora do step-up).
func (c *Challenges) Deliver(challenge, proofJKT, opHash string, verify Verifier) Outcome {
	s, ok := c.store.Get(challenge)
	if !ok {
		return Unknown
	}
	if s.Used {
		return Replayed
	}
	if !c.now().Before(s.ExpiresAt) {
		c.store.Remove(s.ID)
		return Expired
	}
	r, ok := safeVerify(verify, s.Challenge)
	if !ok || !r.Valid {
		return BadAssertion
	}
	if !c.store.Consume(s.ID) {
		return Replayed
	}
	if !constantTimeEqual(s.JKT, proofJKT) {
		return JKTMismatch
	}
	if s.OpHash != opHash {
		return OperationMismatch
	}
	if s.Purpose == StepUp && !r.UserVerified {
		return NoUserVerification
	}
	return OK
}

// safeVerify trata erro, pânico e verificador ausente como asserção recusada (falha fechada).
func safeVerify(verify Verifier, stored []byte) (r WebAuthnResult, ok bool) {
	if verify == nil {
		return WebAuthnResult{}, false
	}
	defer func() {
		if recover() != nil {
			r, ok = WebAuthnResult{}, false
		}
	}()
	res, err := verify(append([]byte(nil), stored...))
	if err != nil {
		return WebAuthnResult{}, false
	}
	return res, true
}
