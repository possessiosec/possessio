// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"time"
)

// ExceptionList guarda as origens que nunca são desviadas (BK-V14, BK-V41), com validade opcional.
type ExceptionList struct {
	clock   Clock
	mu      sync.Mutex
	entries map[string]exception
}

type exception struct {
	reason string
	until  time.Time
}

// NewExceptionList cria a lista vazia.
func NewExceptionList(clock Clock) *ExceptionList {
	return &ExceptionList{clock: clock, entries: map[string]exception{}}
}

// Add põe a origem sem validade.
func (l *ExceptionList) Add(source, reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries[source] = exception{reason: reason}
}

// AddFor põe a origem por um tempo.
func (l *ExceptionList) AddFor(source, reason string, d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries[source] = exception{reason: reason, until: l.clock.Now().Add(d)}
}

// Remove tira a origem.
func (l *ExceptionList) Remove(source string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, source)
}

// Contains diz se a origem está na lista e dentro da validade.
func (l *ExceptionList) Contains(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[source]
	if !ok {
		return false
	}
	if !e.until.IsZero() && !l.clock.Now().Before(e.until) {
		delete(l.entries, source)
		return false
	}
	return true
}

// Capacity é a capacidade da zona (BK-V13).
type Capacity interface{ HasRoom(source string) bool }

// CapacityFunc adapta uma função.
type CapacityFunc func(string) bool

// HasRoom chama a função.
func (f CapacityFunc) HasRoom(s string) bool { return f(s) }

// Action é o que o gate faz com a requisição.
type Action int

const (
	// Normal: o gate aplica a própria decisão.
	Normal Action = iota
	// Divert: vai para a zona de deception.
	Divert
	// FastRefuse: recusa rápida, porque a zona está cheia.
	FastRefuse
)

func (a Action) String() string {
	return [...]string{"NORMAL", "DIVERT", "FAST_REFUSE", "BLOCK"}[a]
}

// Verdict é a decisão; em Divert, Session é o id opaco que a zona usa como semente.
type Verdict struct {
	Action  Action
	Session string
}

// Incident é aberto por falso positivo (BK-V41).
type Incident struct {
	ID     string
	At     time.Time
	Route  string
	Reason string
}

// Diversion é a decisão que o gate consulta a cada requisição (BK-V10, V11, V13, V14, V15, V41).
type Diversion struct {
	modes      *RouteModes
	classifier *Classifier
	exceptions *ExceptionList
	capacity   Capacity
	maxSession time.Duration
	audit      AuditSink
	clock      Clock

	mu             sync.Mutex
	sticky         map[string]stickySession
	wouldDivert    map[string]int
	falsePositives map[string]int

	// admissão na jaula (admission.go); nil = todo sinal de alta confiança vai para a jaula
	admission *AdmissionPolicy
	blocked   map[string]time.Time
	blockedBy map[string]int
	expelled  map[string]int
}

type stickySession struct {
	id, source string
	until      time.Time
}

// NewDiversion monta a decisão.
func NewDiversion(modes *RouteModes, c *Classifier, ex *ExceptionList, capacity Capacity, maxSession time.Duration, audit AuditSink, clock Clock) *Diversion {
	return &Diversion{modes: modes, classifier: c, exceptions: ex, capacity: capacity, maxSession: maxSession, audit: audit, clock: clock,
		sticky: map[string]stickySession{}, wouldDivert: map[string]int{}, falsePositives: map[string]int{},
		blockedBy: map[string]int{}, expelled: map[string]int{}}
}

// Decide nunca entra em pânico para fora: falha interna vira Normal, ou seja, o gate aplica a própria decisão.
func (d *Diversion) Decide(e GateEvent) (v Verdict) {
	defer func() {
		if recover() != nil {
			v = Verdict{Action: Normal}
		}
	}()
	return d.decide(e)
}

func (d *Diversion) decide(e GateEvent) Verdict {
	mode := d.modes.Mode(e.Route)
	key := e.Route + "\x00" + e.Session
	d.mu.Lock()
	defer d.mu.Unlock()
	if mode == Off {
		delete(d.sticky, key)
		return Verdict{Action: Normal}
	}
	if d.exceptions.Contains(e.Source) {
		return Verdict{Action: Normal}
	}
	now := d.clock.Now()
	if d.admission != nil && d.isBlockedLocked(e.Source, now) {
		return Verdict{Action: Block}
	}
	if s, ok := d.sticky[key]; ok {
		if now.Before(s.until) {
			if d.capacity.HasRoom(e.Source) {
				return Verdict{Action: Divert, Session: s.id}
			}
			return Verdict{Action: FastRefuse}
		}
		delete(d.sticky, key)
	}
	if !d.classifier.HighConfidence(e) {
		return Verdict{Action: Normal}
	}
	if mode == Monitor {
		d.wouldDivert[e.Route]++
		return Verdict{Action: Normal}
	}
	if a, why := d.admitLocked(e, now); a == Block {
		d.blockedBy[why]++
		if why != "full" {
			d.blockLocked(e.Source)
		}
		return Verdict{Action: Block}
	}
	if !d.capacity.HasRoom(e.Source) {
		return Verdict{Action: FastRefuse}
	}
	id := randomID(18)
	d.sticky[key] = stickySession{id: id, source: e.Source, until: now.Add(d.maxSession)}
	return Verdict{Action: Divert, Session: id}
}

// Active responde, só lendo, se a sessão já foi desviada pelo gate e ainda está na zona (BK-V18, S-0027).
// Não classifica, não conta e não cria desvio: serve para o Envoy mandar à zona, antes do WAF, quem o gate já
// desviou, sem que o atacante veja a recusa do WAF. Falha interna vira Normal: o pedido segue o caminho
// comum (WAF, gate), que continua decidindo.
func (d *Diversion) Active(route, session string) (v Verdict) {
	defer func() {
		if recover() != nil {
			v = Verdict{Action: Normal}
		}
	}()
	if d.modes.Mode(route) == Off {
		return Verdict{Action: Normal}
	}
	d.mu.Lock()
	s, ok := d.sticky[route+"\x00"+session]
	d.mu.Unlock()
	if !ok || !d.clock.Now().Before(s.until) || d.exceptions.Contains(s.source) {
		return Verdict{Action: Normal}
	}
	if !d.capacity.HasRoom(s.source) {
		return Verdict{Action: FastRefuse}
	}
	return Verdict{Action: Divert, Session: s.id}
}

// Release libera a origem na hora (BK-V14).
func (d *Diversion) Release(source, operator string) {
	d.exceptions.Add(source, "released by "+operator)
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, s := range d.sticky {
		if s.source == source {
			delete(d.sticky, k)
		}
	}
}

// ReportFalsePositive abre incidente, põe a origem na exceção e rebaixa a rota (BK-V41).
func (d *Diversion) ReportFalsePositive(route, source, reason string) Incident {
	d.Release(source, "false-positive review")
	d.exceptions.Add(source, "false positive under review: "+reason)
	d.mu.Lock()
	d.falsePositives[route]++
	d.mu.Unlock()
	d.modes.OnFalsePositive(route)
	inc := Incident{ID: hex.EncodeToString([]byte(randomID(12))), At: d.clock.Now(), Route: route, Reason: reason}
	m := d.modes.Mode(route)
	d.audit.Record(AuditEvent{At: inc.At, Route: route, From: m, To: m, Reason: "incident " + inc.ID + ": false positive: " + reason, Actor: "deceive", Alarm: true})
	return inc
}

// WouldDivert conta o que teria sido desviado em Monitor.
func (d *Diversion) WouldDivert(route string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.wouldDivert[route]
}

// FalsePositives conta os falsos positivos da rota.
func (d *Diversion) FalsePositives(route string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.falsePositives[route]
}

// ResetWindow zera as contagens no começo de uma nova janela.
func (d *Diversion) ResetWindow(route string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.wouldDivert, route)
	delete(d.falsePositives, route)
}

func randomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
