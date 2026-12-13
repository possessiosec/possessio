// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"testing"
	"time"
)

func enforcing(t *testing.T, ck *clk, room *bool) *Diversion {
	t.Helper()
	md := NewRouteModes(Criteria{WindowDays: 0, EndpointCoverage: 0.01, FieldCoverage: 0.01, MaxKSDistance: 0.99, MinEvents: 1}, AuditFunc(func(AuditEvent) {}), ck)
	a, _ := NewActivation("o", "l", "s")
	md.Activate("/r", a)
	md.Recheck("/r", Evidence{EndpointsObserved: 1, EndpointsLearned: 1, FieldsObserved: 1, FieldsLearned: 1, ValidatorsPass: true,
		RealLatencyMs: []float64{1}, FakeLatencyMs: []float64{1}, RealSizeBytes: []float64{1}, FakeSizeBytes: []float64{1}, WouldDivert: 1})
	if md.Mode("/r") != Enforce {
		t.Fatalf("route not in enforce: %v", md.Mode("/r"))
	}
	return NewDiversion(md, NewClassifier(DefaultThresholds(), ck), NewExceptionList(ck),
		CapacityFunc(func(string) bool { return *room }), time.Minute, AuditFunc(func(AuditEvent) {}), ck)
}

// Active só lê: quem o gate já desviou volta à zona antes do WAF (S-0027); quem não foi desviado segue normal,
// e a consulta nunca cria desvio nem conta evento.
func TestActiveOnlyReadsStickyDiversion(t *testing.T) {
	ck := &clk{time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	room := true
	d := enforcing(t, ck, &room)
	if v := d.Active("/r", "s"); v.Action != Normal {
		t.Fatalf("not diverted yet: %v", v)
	}
	for i := 0; i < 5; i++ { // a consulta não alimenta o classificador
		d.Active("/r", "s")
	}
	v := d.Decide(GateEvent{Route: "/r", Source: "a", Session: "s", Path: "/r", Outcome: JTIReplay})
	if v.Action != Divert {
		t.Fatalf("gate did not divert: %v", v)
	}
	if got := d.Active("/r", "s"); got.Action != Divert || got.Session != v.Session {
		t.Fatalf("Active = %v, want divert %s", got, v.Session)
	}
	if got := d.Active("/r", "other"); got.Action != Normal {
		t.Fatalf("other session: %v", got)
	}
	room = false
	if got := d.Active("/r", "s"); got.Action != FastRefuse {
		t.Fatalf("no room: %v", got)
	}
	room = true
	ck.now = ck.now.Add(2 * time.Minute)
	if got := d.Active("/r", "s"); got.Action != Normal {
		t.Fatalf("expired session still diverted: %v", got)
	}
}

func TestActiveRespectsReleaseAndOff(t *testing.T) {
	ck := &clk{time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	room := true
	d := enforcing(t, ck, &room)
	d.Decide(GateEvent{Route: "/r", Source: "a", Session: "s", Path: "/r", Outcome: JTIReplay})
	d.Release("a", "op")
	if got := d.Active("/r", "s"); got.Action != Normal {
		t.Fatalf("released source still diverted: %v", got)
	}
	d.exceptions.Remove("a")
	d.Decide(GateEvent{Route: "/r", Source: "a", Session: "s", Path: "/r", Outcome: JTIReplay})
	d.modes.TurnOff("/r", "op")
	if got := d.Active("/r", "s"); got.Action != Normal {
		t.Fatalf("route off still diverted: %v", got)
	}
}

func TestActivePanicIsNormal(t *testing.T) {
	ck := &clk{time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	room := true
	d := enforcing(t, ck, &room)
	d.Decide(GateEvent{Route: "/r", Source: "a", Session: "s", Path: "/r", Outcome: JTIReplay})
	d.capacity = CapacityFunc(func(string) bool { panic("boom") })
	if got := d.Active("/r", "s"); got.Action != Normal {
		t.Fatalf("%v", got)
	}
}
