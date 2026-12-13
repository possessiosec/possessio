// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"errors"
	"strings"
	"sync"
)

// ReadinessActor é o ator das mudanças automáticas.
const ReadinessActor = "readiness"

// RouteModes guarda o modo por rota, com promoção automática de Monitor para Enforce pela prontidão e
// rebaixamento automático quando ela regride (BK-V11, BK-V16, BK-V17). Toda mudança é auditada.
type RouteModes struct {
	criteria    Criteria
	audit       AuditSink
	clock       Clock
	mu          sync.Mutex
	modes       map[string]Mode
	activations map[string]Activation
}

// NewRouteModes cria o controlador; toda rota começa em Off.
func NewRouteModes(c Criteria, audit AuditSink, clock Clock) *RouteModes {
	return &RouteModes{criteria: c, audit: audit, clock: clock, modes: map[string]Mode{}, activations: map[string]Activation{}}
}

// Mode devolve o modo da rota.
func (r *RouteModes) Mode(route string) Mode {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.modes[route]
}

// Activate tira a rota de Off pela primeira vez.
func (r *RouteModes) Activate(route string, a Activation) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.modes[route] != Off {
		return
	}
	r.activations[route] = a
	r.move(route, Monitor, "activated (legal "+a.LegalSignOff+", SOC "+a.SOCSignOff+")", a.Owner, false)
}

// Resume volta para Monitor uma rota desligada à mão, com o aceite já registrado.
func (r *RouteModes) Resume(route, operator string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.activations[route]; !ok {
		return errors.New("no sign-off on record for " + route + "; use Activate")
	}
	if r.modes[route] == Off {
		r.move(route, Monitor, "resumed", operator, false)
	}
	return nil
}

// TurnOff desliga a rota.
func (r *RouteModes) TurnOff(route, operator string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.modes[route] != Off {
		r.move(route, Off, "turned off", operator, false)
	}
}

// Recheck é a checagem diária (BK-V17).
func (r *RouteModes) Recheck(route string, e Evidence) Report {
	rep := Evaluate(r.criteria, e)
	r.mu.Lock()
	defer r.mu.Unlock()
	switch cur := r.modes[route]; {
	case cur == Monitor && rep.Ready:
		r.move(route, Enforce, "readiness criterion holds", ReadinessActor, false)
	case cur == Enforce && !rep.Ready:
		r.move(route, Monitor, "readiness regressed: "+strings.Join(rep.Failures, "; "), ReadinessActor, true)
	}
	return rep
}

// OnFalsePositive rebaixa com alarme.
func (r *RouteModes) OnFalsePositive(route string) { r.demote(route, "false positive") }

// OnSchemaChange rebaixa com alarme.
func (r *RouteModes) OnSchemaChange(route string) { r.demote(route, "schema change in the real API") }

// OnApplicationRelease rebaixa com alarme.
func (r *RouteModes) OnApplicationRelease(route string) { r.demote(route, "new application release") }

func (r *RouteModes) demote(route, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.modes[route] == Enforce {
		r.move(route, Monitor, reason, ReadinessActor, true)
	}
}

func (r *RouteModes) move(route string, to Mode, reason, actor string, alarm bool) {
	from := r.modes[route]
	r.modes[route] = to
	r.audit.Record(AuditEvent{At: r.clock.Now(), Route: route, From: from, To: to, Reason: reason, Actor: actor, Alarm: alarm})
}
