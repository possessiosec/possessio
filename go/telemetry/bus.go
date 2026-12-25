// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package telemetry

import (
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"possessiosec.com/possessio/go/audit"
)

// Sink é um destino. Offer nunca pode bloquear: quem não consegue aceitar devolve false e conta.
type Sink interface {
	Name() string
	Offer(Event) bool
}

// AuditWriter é a trilha (*audit.Trail).
type AuditWriter interface {
	Append(typ string, fields []audit.Field) (uint64, error)
}

// BusOptions configura o barramento.
type BusOptions struct {
	Queue     int // padrão 65 536 (BK-T30)
	Sanitizer *Sanitizer
	Drops     *Drops
	Trail     AuditWriter // pode ser nil
	Clock     func() time.Time
}

// Bus leva eventos das fontes aos destinos. Emit nunca bloqueia, nunca devolve erro e nunca entra em pânico.
type Bus struct {
	o       BusOptions
	ch      chan item
	sinks   atomic.Pointer[[]Sink]
	done    chan struct{}
	once    sync.Once
	start   time.Time
	started atomic.Bool
	pending atomic.Int64
	lastMu  sync.Mutex
	last    map[string]uint64
}

// NewBus cria o barramento parado; Start liga o worker.
func NewBus(o BusOptions) *Bus {
	if o.Queue <= 0 {
		o.Queue = 65536
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	if o.Drops == nil {
		o.Drops = &Drops{}
	}
	b := &Bus{o: o, ch: make(chan item, o.Queue), done: make(chan struct{}), last: map[string]uint64{}}
	empty := []Sink{}
	b.sinks.Store(&empty)
	return b
}

// Drops devolve os contadores.
func (b *Bus) Drops() *Drops { return b.o.Drops }

// SetSinks troca os destinos de uma vez (mudança no painel).
func (b *Bus) SetSinks(s []Sink) {
	c := append([]Sink(nil), s...)
	b.sinks.Store(&c)
}

// Sinks devolve os destinos atuais.
func (b *Bus) Sinks() []Sink { return *b.sinks.Load() }

// Pending é quantos eventos aceitos ainda não chegaram à trilha e aos destinos.
func (b *Bus) Pending() int64 { return b.pending.Load() }

// Emit enfileira sem bloquear (BK-T30).
func (b *Bus) Emit(r Raw) {
	defer func() { _ = recover() }()
	b.pending.Add(1)
	select {
	case b.ch <- item{r: r}:
	default:
		b.pending.Add(-1)
		who := r.Source
		if _, ok := Catalog[r.Type]; !ok || len(who) > 32 {
			who = "unknown"
		}
		b.o.Drops.Add(who, "bus_full", 1)
	}
}

type item struct {
	r    Raw
	done chan struct{}
}

// EmitWait enfileira e espera o worker entregar o evento aos destinos atuais, até timeout. Serve para anunciar uma
// troca de destino aos destinos antigos antes de ela valer (S-0019). Nunca usar no caminho da requisição.
func (b *Bus) EmitWait(r Raw, timeout time.Duration) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if !b.started.Load() {
		return false
	}
	done := make(chan struct{})
	t := time.NewTimer(timeout)
	defer t.Stop()
	b.pending.Add(1)
	select {
	case b.ch <- item{r: r, done: done}:
	case <-t.C:
		b.pending.Add(-1)
		b.o.Drops.Add(r.Source, "bus_full", 1)
		return false
	}
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// Start liga o worker.
func (b *Bus) Start() {
	if b.started.Swap(true) {
		return
	}
	b.start = b.o.Clock()
	go b.loop()
}

// Close esvazia a fila e para.
func (b *Bus) Close() {
	b.once.Do(func() { close(b.ch) })
	if b.started.Load() {
		<-b.done
	}
}

func (b *Bus) loop() {
	defer close(b.done)
	for it := range b.ch {
		b.handle(it.r)
		b.pending.Add(-1)
		if it.done != nil {
			close(it.done)
		}
	}
}

func (b *Bus) handle(r Raw) {
	defer func() {
		if recover() != nil {
			b.o.Drops.Add("bus", "panic", 1)
		}
	}()
	e, ok := b.o.Sanitizer.Clean(r)
	if !ok {
		return
	}
	if e.Audit() && b.o.Trail != nil {
		if _, err := b.o.Trail.Append(e.Type, trailFields(e)); err != nil {
			b.o.Drops.Add("trail", "write", 1)
		}
	}
	b.fanout(e)
}

func (b *Bus) fanout(e Event) {
	for _, s := range b.Sinks() {
		b.offer(s, e)
	}
}

func (b *Bus) offer(s Sink, e Event) {
	name := "sink"
	defer func() {
		if recover() != nil {
			b.o.Drops.Add(name, "sink", 1)
		}
	}()
	name = s.Name()
	if !s.Offer(e) {
		b.o.Drops.Add(name, "sink_full", 1)
	}
}

// trailFields é a linha da trilha: metadados do evento e os atributos já limpos.
func trailFields(e Event) []audit.Field {
	f := []audit.Field{{K: "id", V: e.ID}, {K: "src", V: e.Source}, {K: "sev", V: e.Severity.String()},
		{K: "outcome", V: e.Outcome}, {K: "reason", V: e.Reason}}
	if e.Component != "" {
		f = append(f, audit.Field{K: "component", V: e.Component})
	}
	for _, k := range e.AttrKeys() {
		switch k {
		case "id", "src", "sev", "outcome", "reason", "component":
			continue
		}
		f = append(f, audit.Field{K: k, V: e.Attrs[k]})
	}
	return f
}

// Tick emite o heartbeat e um telemetry.dropped por causa que descartou desde o último Tick (BK-T31, BK-T33).
// O cmd chama a cada 60 s.
func (b *Bus) Tick() {
	now := b.o.Clock()
	b.Emit(Raw{Source: "telemetry", Type: "telemetry.heartbeat", Outcome: "info", Reason: "telemetry.HEARTBEAT", At: now,
		Attrs: map[string]any{"destinations": len(b.Sinks()), "uptime_s": int64(now.Sub(b.start) / time.Second)}})
	b.lastMu.Lock()
	defer b.lastMu.Unlock()
	for k, v := range b.o.Drops.Snapshot() {
		if d := v - b.last[k]; d > 0 {
			b.last[k] = v
			attrs := map[string]any{"cause": k, "count": saturatingInt64(d)}
			if i := strings.IndexByte(k, '/'); i > 0 {
				if _, isSource := sources[k[:i]]; !isSource {
					attrs["destination"] = k[:i]
				}
			}
			b.Emit(Raw{Source: "telemetry", Type: "telemetry.dropped", Outcome: "alert", Reason: "telemetry.DROPPED", At: now, Attrs: attrs})
		}
	}
}

// saturatingInt64 converte um contador sem sinal para o int64 do evento, parando em MaxInt64 em vez de virar negativo.
func saturatingInt64(n uint64) int64 {
	if n > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(n)
}

var sources = map[string]bool{"gate": true, "guard": true, "waf": true, "sensor": true, "fence": true, "deceive": true,
	"tetragon": true, "panel": true, "bundle": true, "audit": true, "telemetry": true, "unknown": true, "bus": true, "trail": true,
	"history": true, "advisor": true, "egress": true}
