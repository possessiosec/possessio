// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package syslog

import (
	"errors"
	"sort"
	"sync"
	"time"

	"possessiosec.com/possessio/go/telemetry"
)

// Manager mantém um Sender por destino ligado e os entrega ao barramento (BK-T32, BK-T55).
type Manager struct {
	bus       *telemetry.Bus
	o         SenderOptions
	clock     func() time.Time
	mu        sync.Mutex
	senders   map[string]*Sender
	digests   map[string]string
	lastPlain time.Time
}

// NewManager cria o gerente; clock nil usa a hora do sistema.
func NewManager(bus *telemetry.Bus, o SenderOptions, clock func() time.Time) *Manager {
	if clock == nil {
		clock = time.Now
	}
	if o.Drops == nil {
		o.Drops = bus.Drops()
	}
	return &Manager{bus: bus, o: o, clock: clock, senders: map[string]*Sender{}, digests: map[string]string{}}
}

// Apply troca a configuração: destino igual fica, mudado é recriado, removido ou desligado é fechado.
// Devolve um erro por destino que não pôde subir; os outros seguem.
func (m *Manager) Apply(ds []Destination) []error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	want := map[string]Destination{}
	for _, d := range ds {
		if d.Enabled && len(want) < MaxDestinations {
			d.Defaults()
			want[d.ID] = d
		}
	}
	for id, s := range m.senders {
		if d, ok := want[id]; !ok || d.Digest() != m.digests[id] {
			s.Close()
			delete(m.senders, id)
			delete(m.digests, id)
		}
	}
	for id, d := range want {
		if _, ok := m.senders[id]; ok {
			continue
		}
		s, err := NewSender(d, m.o)
		if err != nil {
			errs = append(errs, errors.New(id+": "+err.Error()))
			continue
		}
		s.Start()
		m.senders[id], m.digests[id] = s, d.Digest()
	}
	ids := make([]string, 0, len(m.senders))
	for id := range m.senders {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	sinks := make([]telemetry.Sink, 0, len(ids))
	for _, id := range ids {
		sinks = append(sinks, m.senders[id])
	}
	m.bus.SetSinks(sinks)
	return errs
}

// Test manda um telemetry.test pelo pipeline real; só o destino nomeado o aceita (BK-T60).
func (m *Manager) Test(id string) error {
	m.mu.Lock()
	_, ok := m.senders[id]
	m.mu.Unlock()
	if !ok {
		return errors.New("syslog: destination not running")
	}
	m.bus.Emit(telemetry.Raw{Source: "telemetry", Type: "telemetry.test", Outcome: "info", Reason: "telemetry.TEST", At: m.clock(),
		Attrs: map[string]any{"destination": id}})
	return nil
}

// Tick repete o aviso de destino em texto claro a cada hora (BK-T52). O cmd chama a cada minuto.
func (m *Manager) Tick() {
	now := m.clock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.lastPlain.IsZero() && now.Sub(m.lastPlain) < time.Hour {
		return
	}
	sent := false
	for id, s := range m.senders {
		if len(s.d.Alerts()) > 0 {
			sent = true
			m.bus.Emit(telemetry.Raw{Source: "telemetry", Type: "telemetry.plaintext_destination", Outcome: "alert", Reason: "telemetry.PLAINTEXT",
				At: now, Attrs: map[string]any{"destination": id, "transport": s.d.Transport}})
		}
	}
	if sent {
		m.lastPlain = now
	}
}

// Pending é quantos eventos ainda estão só na memória dos destinos: nem enviados nem no spool.
func (m *Manager) Pending() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, s := range m.senders {
		n += s.pending.Load()
	}
	return n
}

// Stats devolve os contadores por destino.
func (m *Manager) Stats() map[string]Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Stats{}
	for id, s := range m.senders {
		out[id] = s.Stats()
	}
	return out
}

// Close fecha todos os destinos.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.senders {
		s.Close()
		delete(m.senders, id)
	}
	m.bus.SetSinks(nil)
}
