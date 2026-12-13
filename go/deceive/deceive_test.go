// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"testing"
	"time"
)

type clk struct{ now time.Time }

func (c *clk) Now() time.Time { return c.now }

// Uma falha inesperada dentro da decisão nunca vira desvio nem erro para o gate: vira NORMAL.
func TestDecidePanicIsNormal(t *testing.T) {
	ck := &clk{time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)}
	md := NewRouteModes(DefaultCriteria(), AuditFunc(func(AuditEvent) {}), ck)
	a, _ := NewActivation("o", "l", "s")
	md.Activate("/r", a)
	d := NewDiversion(md, NewClassifier(DefaultThresholds(), ck), NewExceptionList(ck), CapacityFunc(func(string) bool { panic("boom") }), time.Minute, AuditFunc(func(AuditEvent) {}), ck)
	if v := d.Decide(GateEvent{Route: "/r", Source: "a", Session: "s", Path: "/r", Outcome: JTIReplay}); v.Action != Normal {
		t.Fatalf("%v", v)
	}
}

func TestUnknownOutcomeNameIsRejected(t *testing.T) {
	if _, ok := ParseOutcome("SOMETHING"); ok {
		t.Fatal("unknown outcome accepted")
	}
}
