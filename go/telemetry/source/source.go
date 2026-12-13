// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package source liga as fontes do processo Go ao barramento (telemetry.md §9): gate (gate.DecisionLog), guard
// (guard.Telemetry) e deceive (deceive.AuditSink). Os adaptadores só copiam campos declarados; o Sanitizer decide
// o resto. Nenhum deles bloqueia, devolve erro ou muda a decisão.
package source

import (
	"strings"
	"time"

	"possessiosec.com/possessio/go/deceive"
	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/telemetry"
)

// Emitter é bus.Emit.
type Emitter func(telemetry.Raw)

// Gate é um gate.DecisionLog que emite gate.decision (BK-T70).
type Gate struct{ Emit Emitter }

// Record nunca bloqueia: Emit só enfileira.
func (g Gate) Record(r gate.DecisionRecord) {
	if g.Emit == nil {
		return
	}
	defer func() { _ = recover() }()
	g.Emit(g.raw(r))
}

func (Gate) raw(r gate.DecisionRecord) telemetry.Raw {
	outcome, level := "info", ""
	switch r.Decision {
	case "allow":
		outcome, level = "allow", "info"
	case "monitor-allow":
		outcome, level = "monitor_allow", "info"
	case "deny":
		outcome = "deny"
	case "challenge":
		outcome = "challenge"
	}
	if r.Status >= 500 {
		level = "warning"
	}
	reason := r.Reason
	if reason == "" {
		reason = "gate." + strings.ToUpper(strings.ReplaceAll(r.Decision, "-", "_"))
	}
	attrs := map[string]any{"rid": r.RID, "caller": r.Caller, "method": r.Method, "route": r.Route, "mode": r.Mode,
		"decision": r.Decision, "status": r.Status, "config": r.ConfigHash}
	// identificadores vão crus para o Sanitizer, que os pseudonimiza; o sub_hash sem chave nunca sai como está
	for k, v := range map[string]string{"jkt": r.JKT, "device_id": r.DeviceID, "x5t": r.X5t, "sub": r.SubHash} {
		if v != "" {
			attrs[k] = v
		}
	}
	for k, v := range attrs {
		if s, ok := v.(string); ok && s == "" {
			delete(attrs, k)
		}
	}
	return telemetry.Raw{Source: "gate", Type: "gate.decision", Outcome: outcome, Reason: reason, Level: level, At: r.At,
		Component: "gate", Attrs: attrs}
}

// Tee manda a mesma decisão a vários logs (o log encadeado e o barramento, por exemplo).
func Tee(logs ...gate.DecisionLog) gate.DecisionLog { return tee(logs) }

type tee []gate.DecisionLog

// Record repassa a cada um, isolando pânicos.
func (t tee) Record(r gate.DecisionRecord) {
	for _, l := range t {
		func() {
			defer func() { _ = recover() }()
			l.Record(r)
		}()
	}
}

// Guard é um guard.Telemetry que emite guard.event (BK-T72).
type Guard struct{ Emit Emitter }

// Event copia os campos declarados do BK-G92.
func (g Guard) Event(e guard.Event) {
	if g.Emit == nil {
		return
	}
	defer func() { _ = recover() }()
	attrs := map[string]any{}
	for k, v := range map[string]string{"kind": e.Kind, "application": e.Application, "release": e.Release, "subject": e.Subject,
		"detail": e.Detail, "path": e.Path} {
		if v != "" {
			attrs[k] = v
		}
	}
	if p, ok := attrs["path"].(string); ok && (!strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#")) {
		delete(attrs, "path") // só caminho declarado de contrato (BK-T72)
	}
	g.Emit(telemetry.Raw{Source: "guard", Type: "guard.event", Outcome: "info", Reason: "guard." + e.Kind, Component: "gate", Attrs: attrs})
}

// Latency é métrica, não evento: não sai pela telemetria de eventos.
func (Guard) Latency(string, time.Duration) {}

// Deceive é um deceive.AuditSink que emite deceive.mode_change (BK-T71). O motivo em texto livre não sai.
type Deceive struct{ Emit Emitter }

// Record copia rota, modos, autor e alarme.
func (d Deceive) Record(e deceive.AuditEvent) {
	if d.Emit == nil {
		return
	}
	defer func() { _ = recover() }()
	level := ""
	if e.Alarm {
		level = "alert"
	}
	d.Emit(telemetry.Raw{Source: "deceive", Type: "deceive.mode_change", Outcome: "change", Level: level, At: e.At, Component: "gate",
		Reason: "deceive." + e.From.String() + "_TO_" + e.To.String(),
		Attrs:  map[string]any{"route": e.Route, "from": e.From.String(), "to": e.To.String(), "actor": e.Actor, "alarm": e.Alarm}})
}

var (
	_ gate.DecisionLog  = Gate{}
	_ guard.Telemetry   = Guard{}
	_ deceive.AuditSink = Deceive{}
)
