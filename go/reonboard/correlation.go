// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import "time"

// Cardinality é o tipo de política de correlação (BK-O51).
type Cardinality string

// Políticas.
const (
	OneToOne   Cardinality = "one_to_one"
	OneToMany  Cardinality = "one_to_many"
	ManyToMany Cardinality = "many_to_many"
)

var cardRank = map[Cardinality]int{OneToOne: 0, OneToMany: 1, ManyToMany: 2}

// Policy é a política de correlação. Groups mapeia o pseudônimo da conta ao grupo compartilhado.
type Policy struct {
	Kind                  Cardinality
	MaxPasskeysPerAccount int
	MaxAccountsPerPasskey int // só em many_to_many
	Groups                map[string]string
	Mode                  Mode // normal: enforce por padrão; paranoia: sempre enforce (BK-O53)
}

// DefaultPolicy é a política padrão: 1 passkey → 1 conta, 1 conta → até 5 passkeys.
func DefaultPolicy() Policy {
	return Policy{Kind: OneToMany, MaxPasskeysPerAccount: 5, Mode: ModeEnforce}
}

func (p Policy) passkeyCap() int {
	switch {
	case p.Kind == OneToOne:
		return 1
	case p.MaxPasskeysPerAccount <= 0:
		return 5
	}
	return p.MaxPasskeysPerAccount
}

func (p Policy) accountCap() int {
	if p.Kind != ManyToMany {
		return 1
	}
	if p.MaxAccountsPerPasskey <= 0 {
		return 3
	}
	return p.MaxAccountsPerPasskey
}

// Estados de aresta.
const (
	EdgeActive    = "active"
	EdgePending   = "pending"
	EdgeSuspended = "suspended"
)

// Edge é uma aresta (hash da credencial, pseudônimo da conta) (BK-O50).
type Edge struct {
	Cred, Acct      string
	Status          string
	First, LastSeen time.Time
	Count           int
}

// LinkDecision é o resultado da política para um login legado dentro de uma sessão de passkey.
type LinkDecision int

// Decisões.
const (
	LinkAllowed LinkDecision = iota
	LinkPending
	LinkViolation
)

// Evaluate decide se a credencial pode entrar na conta (BK-O51, BK-O52). As arestas registram o que
// aconteceu; nunca concedem além da política.
func (p Policy) Evaluate(edges []Edge, cred, acct string) LinkDecision {
	var mine []Edge
	for _, e := range edges {
		if e.Cred == cred && e.Status != EdgeSuspended {
			mine = append(mine, e)
		}
	}
	accounts := 0
	var group string
	for _, e := range mine {
		if e.Acct == acct {
			if e.Status == EdgeActive {
				return LinkAllowed
			}
			return LinkPending
		}
		if e.Status == EdgeActive {
			accounts++
			if group == "" {
				group = p.Groups[e.Acct]
			}
		}
	}
	if accounts == 0 || p.Kind != ManyToMany {
		return LinkViolation
	}
	if g := p.Groups[acct]; g == "" || g != group || accounts >= p.accountCap() {
		return LinkViolation
	}
	return LinkPending
}

// CheckPolicyChange exige a segunda assinatura local para afrouxar (BK-O51): tipo mais frouxo, tetos
// maiores, grupo novo ou maior, ou modo saindo de enforce.
func CheckPolicyChange(old, next Policy, signers []Signer) error {
	n, twoParty := distinct(signers)
	if n == 0 {
		return ErrNoSignature
	}
	if _, ok := cardRank[next.Kind]; !ok {
		return ErrPosture
	}
	loosen := cardRank[next.Kind] > cardRank[old.Kind] ||
		next.passkeyCap() > old.passkeyCap() || next.accountCap() > old.accountCap() ||
		(next.Mode == ModeMonitor || next.Mode == ModeOff) && old.mode() == ModeEnforce
	for acct, g := range next.Groups {
		if old.Groups[acct] != g {
			loosen = true
		}
	}
	if loosen && !twoParty {
		return ErrSecondSignature
	}
	return nil
}

func (p Policy) mode() Mode {
	if p.Mode == "" {
		return ModeEnforce
	}
	return p.Mode
}
