// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/reonboard/webauthn"
)

// Estados de credencial (BK-O28).
const (
	CredActive      = "active"
	CredHeld        = "held"        // fila de revisão (BK-O23, BK-O24, S2)
	CredSuspended   = "suspended"   // S1: até reverificar com o código da própria conta
	CredQuarantined = "quarantined" // BK-O27, BK-O92: entra, mas não acrescenta nem remove outras
)

// CredentialRecord é o que o cadastro guarda de uma passkey. O id fica só como hash (BK-O81).
type CredentialRecord struct {
	Hash          string
	Acct          string
	Key           webauthn.Credential // ID zerado ao guardar
	Status        string
	Created       time.Time
	EpochVerified bool
}

// ReviewItem é uma matrícula retida para revisão (BK-O23, BK-O24, BK-O25).
type ReviewItem struct {
	ID, Cred, Acct, Reason string
	Created                time.Time
}

// Store é o cadastro de credenciais, arestas e revisões. Em produção a escrita é do possessio-enroll
// (escritor único, S-0006) e o gate lê com cache ≤ 60 s (BK-E22); MemoryStore serve aos testes e à
// implantação de nó único.
type Store interface {
	Credential(hash string) (CredentialRecord, bool, error)
	CredentialsOf(acct string) ([]CredentialRecord, error)
	PutCredential(CredentialRecord) error
	DeleteCredential(hash string) error
	Edges(cred string) ([]Edge, error)
	PutEdge(Edge) error
	PutReview(ReviewItem) error
	TakeReview(id string) (ReviewItem, bool, error)
	PurgeEdges(before time.Time) (int, error)
	DeviceLinks(device string) ([]DeviceLink, error)
	PutDeviceLink(DeviceLink) error
}

// MemoryStore é o Store em memória.
type MemoryStore struct {
	mu      sync.Mutex
	creds   map[string]CredentialRecord
	edges   map[string]Edge // cred|acct
	reviews map[string]ReviewItem
	devices map[string]DeviceLink // device|cred|acct
}

// NewMemoryStore cria o cadastro em memória.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{creds: map[string]CredentialRecord{}, edges: map[string]Edge{}, reviews: map[string]ReviewItem{}, devices: map[string]DeviceLink{}}
}

// Credential implementa Store.
func (s *MemoryStore) Credential(h string) (CredentialRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.creds[h]
	return c, ok, nil
}

// CredentialsOf implementa Store.
func (s *MemoryStore) CredentialsOf(acct string) ([]CredentialRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []CredentialRecord
	for _, c := range s.creds {
		if c.Acct == acct {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// PutCredential implementa Store.
func (s *MemoryStore) PutCredential(c CredentialRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.Key.ID = nil
	s.creds[c.Hash] = c
	return nil
}

// DeleteCredential apaga a credencial e as arestas dela (BK-O55).
func (s *MemoryStore) DeleteCredential(h string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.creds, h)
	for k, e := range s.edges {
		if e.Cred == h {
			delete(s.edges, k)
		}
	}
	for k, l := range s.devices {
		if l.Cred == h {
			delete(s.devices, k)
		}
	}
	return nil
}

// Edges implementa Store.
func (s *MemoryStore) Edges(cred string) ([]Edge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Edge
	for _, e := range s.edges {
		if e.Cred == cred {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Acct < out[j].Acct })
	return out, nil
}

// PutEdge implementa Store.
func (s *MemoryStore) PutEdge(e Edge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.edges[e.Cred+"|"+e.Acct] = e
	return nil
}

// DeviceLinks implementa Store.
func (s *MemoryStore) DeviceLinks(device string) ([]DeviceLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []DeviceLink
	for _, l := range s.devices {
		if l.Device == device {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cred+out[i].Acct < out[j].Cred+out[j].Acct })
	return out, nil
}

// PutDeviceLink implementa Store.
func (s *MemoryStore) PutDeviceLink(l DeviceLink) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.Acct == "" {
		s.devices[l.Device+"|"+l.Cred+"|"] = l
	} else {
		s.devices[l.Device+"||"+l.Acct] = l
	}
	return nil
}

// PutReview implementa Store.
func (s *MemoryStore) PutReview(r ReviewItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reviews[r.ID] = r
	return nil
}

// TakeReview implementa Store.
func (s *MemoryStore) TakeReview(id string) (ReviewItem, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.reviews[id]
	delete(s.reviews, id)
	return r, ok, nil
}

// PurgeEdges apaga arestas sem uso desde before (BK-O82).
func (s *MemoryStore) PurgeEdges(before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, e := range s.edges {
		if e.LastSeen.Before(before) {
			delete(s.edges, k)
			n++
		}
	}
	for k, l := range s.devices {
		if l.LastSeen.Before(before) {
			delete(s.devices, k)
		}
	}
	return n, nil
}

// Reviews lista a fila de revisão.
func (s *MemoryStore) Reviews() []ReviewItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ReviewItem, 0, len(s.reviews))
	for _, r := range s.reviews {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Dump é tudo o que o cadastro guarda, em texto, para o teste de minimização (OT-33).
func (s *MemoryStore) Dump() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	keys := make([]string, 0, len(s.creds))
	for k := range s.creds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := s.creds[k]
		fmt.Fprintf(&b, "cred %s acct=%s status=%s alg=%d count=%d aaguid=%x\n", c.Hash, c.Acct, c.Status, c.Key.Alg, c.Key.SignCount, c.Key.AAGUID)
	}
	for _, e := range s.edges {
		fmt.Fprintf(&b, "edge %s %s %s %d\n", e.Cred, e.Acct, e.Status, e.Count)
	}
	for _, l := range s.devices {
		fmt.Fprintf(&b, "device %s %s %s %s\n", l.Device, l.Cred, l.Acct, l.Grant)
	}
	for _, r := range s.reviews {
		fmt.Fprintf(&b, "review %s %s %s %s\n", r.ID, r.Cred, r.Acct, r.Reason)
	}
	return b.String()
}
