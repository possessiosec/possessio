// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"slices"
	"sync"
	"time"

	"possessiosec.com/possessio/go/server"
)

// InMemoryAuditLog é a auditoria em memória, para testes e laboratório.
type InMemoryAuditLog struct {
	mu      sync.Mutex
	entries []AuditEntry
}

// Append anexa uma cópia.
func (l *InMemoryAuditLog) Append(e AuditEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, e.clone())
	return nil
}

// Entries é uma cópia: mudar a cópia não muda a auditoria.
func (l *InMemoryAuditLog) Entries() []AuditEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]AuditEntry, len(l.entries))
	for i, e := range l.entries {
		out[i] = e.clone()
	}
	return out
}

// InMemoryChallengeStore guarda desafios em memória, para uma instância só e para testes.
type InMemoryChallengeStore struct {
	mu sync.Mutex
	m  map[string]Challenge
}

// NewInMemoryChallengeStore cria o store vazio.
func NewInMemoryChallengeStore() *InMemoryChallengeStore {
	return &InMemoryChallengeStore{m: map[string]Challenge{}}
}

func (s *InMemoryChallengeStore) Put(c Challenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[c.Value] = c
	return nil
}

func (s *InMemoryChallengeStore) Take(value string) (*Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[value]
	if !ok {
		return nil, nil
	}
	delete(s.m, value)
	return &c, nil
}

// Purge remove os vencidos; chame de tempos em tempos.
func (s *InMemoryChallengeStore) Purge(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, c := range s.m {
		if !c.ExpiresAt.After(now) {
			delete(s.m, k)
		}
	}
}

// InMemoryDeviceRegistry é o cadastro em memória, para testes e laboratório. Produção usa
// PostgresEnrollmentStore (BK-A30..A33).
type InMemoryDeviceRegistry struct {
	mu           sync.Mutex
	order        []string
	devices      map[string]RegisteredDevice
	usedKeys     map[string]bool
	observations []Observation
}

// NewInMemoryDeviceRegistry cria o cadastro vazio.
func NewInMemoryDeviceRegistry() *InMemoryDeviceRegistry {
	return &InMemoryDeviceRegistry{devices: map[string]RegisteredDevice{}, usedKeys: map[string]bool{}}
}

func (r *InMemoryDeviceRegistry) each(f func(RegisteredDevice) bool) []RegisteredDevice {
	var out []RegisteredDevice
	for _, id := range r.order {
		if d := r.devices[id]; f(d) {
			out = append(out, d.clone())
		}
	}
	return out
}

func first(l []RegisteredDevice) *RegisteredDevice {
	if len(l) == 0 {
		return nil
	}
	return &l[0]
}

func (r *InMemoryDeviceRegistry) ByID(id string) (*RegisteredDevice, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[id]
	if !ok {
		return nil, nil
	}
	d = d.clone()
	return &d, nil
}

func (r *InMemoryDeviceRegistry) byJKT(jkt string) *RegisteredDevice {
	return first(r.each(func(d RegisteredDevice) bool { return slices.Contains(d.JKTs(), jkt) }))
}

func (r *InMemoryDeviceRegistry) ByJKT(jkt string) (*RegisteredDevice, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byJKT(jkt), nil
}

func (r *InMemoryDeviceRegistry) ByX5t(x5t string) (*RegisteredDevice, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return first(r.each(func(d RegisteredDevice) bool { return d.X5tS256 == x5t })), nil
}

func (r *InMemoryDeviceRegistry) BySubject(sub string) ([]RegisteredDevice, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.each(func(d RegisteredDevice) bool { return d.Subject == sub }), nil
}

func (r *InMemoryDeviceRegistry) WithPendingRevocations() ([]RegisteredDevice, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.each(func(d RegisteredDevice) bool { return len(d.PendingRevocations) > 0 }), nil
}

func (r *InMemoryDeviceRegistry) WithPendingAttestation() ([]RegisteredDevice, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.each(func(d RegisteredDevice) bool { return d.State == PendingAttestation }), nil
}

func (r *InMemoryDeviceRegistry) KeyUsed(spki string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.usedKeys[spki], nil
}

func (r *InMemoryDeviceRegistry) Insert(d RegisteredDevice) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.devices[d.DeviceID]; ok || r.usedKeys[d.SPKIS256] || r.byJKT(d.CurrentJKT) != nil {
		return ErrConflict
	}
	r.devices[d.DeviceID] = d.clone()
	r.order = append(r.order, d.DeviceID)
	r.usedKeys[d.SPKIS256] = true
	return nil
}

func (r *InMemoryDeviceRegistry) Replace(before, after RegisteredDevice) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.devices[before.DeviceID]
	if before.DeviceID != after.DeviceID || !ok || !cur.Equal(before) {
		return ErrConflict
	}
	if after.SPKIS256 != before.SPKIS256 && r.usedKeys[after.SPKIS256] {
		return ErrConflict
	}
	if after.CurrentJKT != before.CurrentJKT {
		if h := r.byJKT(after.CurrentJKT); h != nil && h.DeviceID != after.DeviceID {
			return ErrConflict
		}
	}
	r.devices[after.DeviceID] = after.clone()
	r.usedKeys[after.SPKIS256] = true
	return nil
}

func (r *InMemoryDeviceRegistry) AppendObservation(o Observation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observations = append(r.observations, o)
	return nil
}

// All é a cópia de todos os aparelhos, na ordem de matrícula.
func (r *InMemoryDeviceRegistry) All() []RegisteredDevice {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.each(func(RegisteredDevice) bool { return true })
}

// Observations é a cópia das observações.
func (r *InMemoryDeviceRegistry) Observations() []Observation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.observations)
}

// Reader é o leitor para o gate e o IdP sobre este cadastro.
func (r *InMemoryDeviceRegistry) Reader(audit AuditLog) RegistryReader {
	return NewStoreRegistryReader(r, audit)
}

// ---- leitores ----

// StoreRegistryReader é o RegistryReader sobre um DeviceRegistry. Só lê; Observe anexa e, quando a observação
// não confere com o cadastro (outra chave, outro usuário, outro certificado), audita como observation_refused.
// Nunca muda o aparelho (BK-A30, ST-25).
type StoreRegistryReader struct {
	store DeviceRegistry
	audit AuditLog
}

// NewStoreRegistryReader monta o leitor.
func NewStoreRegistryReader(store DeviceRegistry, audit AuditLog) *StoreRegistryReader {
	return &StoreRegistryReader{store, audit}
}

func record(d *RegisteredDevice, err error) (*server.DeviceRecord, error) {
	if err != nil {
		return nil, unavailable(err)
	}
	if d == nil {
		return nil, nil
	}
	return d.DeviceRecord(), nil
}

func (s *StoreRegistryReader) FindByJKT(jkt string) (*server.DeviceRecord, error) {
	return record(s.store.ByJKT(jkt))
}
func (s *StoreRegistryReader) FindByDeviceID(id string) (*server.DeviceRecord, error) {
	return record(s.store.ByID(id))
}
func (s *StoreRegistryReader) FindByX5t(x5t string) (*server.DeviceRecord, error) {
	return record(s.store.ByX5t(x5t))
}

func (s *StoreRegistryReader) HasBoundDevice(sub string) (bool, error) {
	ds, err := s.store.BySubject(sub)
	if err != nil {
		return false, unavailable(err)
	}
	// BK-X3: "já foi vinculado". Só o aparelho que nunca chegou a valer (pending_attestation) fica de fora.
	return slices.ContainsFunc(ds, func(d RegisteredDevice) bool { return d.State != PendingAttestation }), nil
}

func (s *StoreRegistryReader) Observe(o Observation) error {
	if err := s.store.AppendObservation(o); err != nil {
		return unavailable(err)
	}
	var d *RegisteredDevice
	var err error
	switch {
	case o.DeviceID != "":
		d, err = s.store.ByID(o.DeviceID)
	case o.JKT != "":
		d, err = s.store.ByJKT(o.JKT)
	}
	if err != nil {
		return unavailable(err)
	}
	mismatch := ""
	switch {
	case d != nil:
		mismatch = mismatchOf(*d, o)
	case o.DeviceID != "":
		mismatch = "device"
	}
	if mismatch == "" {
		return nil
	}
	after := map[string]string{"mismatch": mismatch}
	for k, v := range map[string]string{"jkt": o.JKT, "x5tS256": o.X5tS256, "subject": o.Subject} {
		if v != "" {
			after[k] = v
		}
	}
	return s.audit.Append(AuditEntry{At: o.At, Actor: o.Source, Action: "observation_refused", DeviceID: o.DeviceID, After: after})
}

func mismatchOf(d RegisteredDevice, o Observation) string {
	switch {
	case o.Subject != "" && o.Subject != d.Subject:
		return "subject"
	case o.JKT != "" && !slices.Contains(d.JKTs(), o.JKT):
		return "jkt"
	case o.X5tS256 != "" && o.X5tS256 != d.X5tS256:
		return "x5tS256"
	}
	return ""
}
