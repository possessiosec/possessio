// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"fmt"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func state() State {
	return State{Mode: ModeMonitor, MonitorSince: t0, RuleSet: RuleSetVersion}
}

// clean builds a window with n gate-allowed requests from many sources and no WAF match.
func clean(n int) *Window {
	w := NewWindow()
	for i := 0; i < n; i++ {
		w.AddAccess(Access{RequestID: fmt.Sprintf("r%d", i), Code: 200, Flags: "-", Upstream: "10.0.0.5:8000", Source: fmt.Sprintf("198.51.100.%d", i%200)})
	}
	return w
}

func TestNotBeforeThreeDays(t *testing.T) {
	d := Evaluate(DefaultPolicy(), state(), clean(20000), t0.Add(71*time.Hour))
	if d.Action != ActionStay || d.Reason != ReasonTooEarly {
		t.Fatalf("got %+v", d)
	}
}

func TestPromotesAfterThreeDaysWhenClean(t *testing.T) {
	d := Evaluate(DefaultPolicy(), state(), clean(20000), t0.Add(72*time.Hour))
	if d.Action != ActionPromote {
		t.Fatalf("got %+v", d)
	}
}

func TestNeedsMinimumTrafficAndSources(t *testing.T) {
	d := Evaluate(DefaultPolicy(), state(), clean(500), t0.Add(96*time.Hour))
	if d.Action != ActionStay || d.Reason != ReasonTooFewRequests {
		t.Fatalf("got %+v", d)
	}
	w := NewWindow()
	for i := 0; i < 20000; i++ {
		w.AddAccess(Access{RequestID: fmt.Sprintf("r%d", i), Code: 200, Flags: "-", Upstream: "u", Source: fmt.Sprintf("s%d", i%10)})
	}
	d = Evaluate(DefaultPolicy(), state(), w, t0.Add(96*time.Hour))
	if d.Action != ActionStay || d.Reason != ReasonTooFewSources {
		t.Fatalf("got %+v", d)
	}
}

func TestStaysWhenWouldBlockLegitimateTraffic(t *testing.T) {
	w := clean(20000)
	// 0.5 % of requests that the gate allowed would have been blocked, spread over many sources.
	for i := 0; i < 100; i++ {
		w.AddMatch(Match{Rule: 942100, TxID: fmt.Sprintf("r%d", i*7), Disruptive: false})
		w.AddMatch(Match{Rule: 949110, TxID: fmt.Sprintf("r%d", i*7), Disruptive: true})
	}
	d := Evaluate(DefaultPolicy(), state(), w, t0.Add(96*time.Hour))
	if d.Action != ActionStay || d.Reason != ReasonFalsePositives {
		t.Fatalf("got %+v", d)
	}
	if len(d.TopRules) == 0 || d.TopRules[0] != 942100 {
		t.Fatalf("the contributing rule must be named for tuning: %+v", d)
	}
}

func TestBlocksOfRefusedOrUnknownRequestsDoNotCount(t *testing.T) {
	w := clean(20000)
	for i := 0; i < 5000; i++ {
		id := fmt.Sprintf("attack%d", i)
		w.AddAccess(Access{RequestID: id, Code: 401, Flags: "UAEX", Upstream: "-", Source: "203.0.113.9"})
		w.AddMatch(Match{Rule: 949110, TxID: id, Disruptive: true})
		w.AddMatch(Match{Rule: 949110, TxID: "never-logged-" + id, Disruptive: true})
	}
	d := Evaluate(DefaultPolicy(), state(), w, t0.Add(96*time.Hour))
	if d.Action != ActionPromote {
		t.Fatalf("attack traffic the gate refused must not hold the WAF in monitor: %+v", d)
	}
}

func TestOneSourceCannotHoldMonitorAlone(t *testing.T) {
	// An authenticated attacker sends payloads the gate allows, to keep the WAF in monitor (ST-136).
	w := clean(20000)
	for i := 0; i < 400; i++ {
		id := fmt.Sprintf("poison%d", i)
		w.AddAccess(Access{RequestID: id, Code: 200, Flags: "-", Upstream: "u", Source: "203.0.113.66"})
		w.AddMatch(Match{Rule: 949110, TxID: id, Disruptive: true})
	}
	d := Evaluate(DefaultPolicy(), state(), w, t0.Add(96*time.Hour))
	if d.Action != ActionPromote {
		t.Fatalf("a single source is capped at 5 %% of the false positive count: %+v", d)
	}
}

func TestRuleSetChangeRestartsTheClock(t *testing.T) {
	s := state()
	p := DefaultPolicy()
	p.RuleSet = "coraza-3.8.1+crs-4.26.0+possessio-2"
	d := Evaluate(p, s, clean(20000), t0.Add(96*time.Hour))
	if d.Action != ActionRestart || d.Reason != ReasonRuleSetChanged {
		t.Fatalf("got %+v", d)
	}
}

func TestPromotionHoldAfterHumanDemotion(t *testing.T) {
	s := state()
	s.HoldUntil = t0.Add(10 * 24 * time.Hour)
	d := Evaluate(DefaultPolicy(), s, clean(20000), t0.Add(96*time.Hour))
	if d.Action != ActionStay || d.Reason != ReasonHeld {
		t.Fatalf("got %+v", d)
	}
}

func TestMonitorExpiresIntoEnforceAfterThirtyDays(t *testing.T) {
	// S-0003: monitor turns into enforce when its expiry passes, even when not ready, with alarms before.
	w := clean(20000)
	for i := 0; i < 200; i++ {
		w.AddMatch(Match{Rule: 949110, TxID: fmt.Sprintf("r%d", i*3), Disruptive: true})
	}
	d := Evaluate(DefaultPolicy(), state(), w, t0.Add(30*24*time.Hour))
	if d.Action != ActionPromote || d.Reason != ReasonExpired {
		t.Fatalf("got %+v", d)
	}
	d = Evaluate(DefaultPolicy(), state(), w, t0.Add(27*24*time.Hour))
	if d.Action != ActionStay || !d.Alarm {
		t.Fatalf("alarm expected in the last 3 days: %+v", d)
	}
}

func TestEnforceIsNeverDemotedAutomatically(t *testing.T) {
	// Refusal volume at the WAF is attacker controlled (it sees unauthenticated traffic), so a spike alarms but never
	// switches the WAF back to monitor (anti-downgrade, S-0003; ST-137).
	s := State{Mode: ModeEnforce, MonitorSince: t0, RuleSet: RuleSetVersion}
	w := clean(100)
	for i := 0; i < 100000; i++ {
		w.AddMatch(Match{Rule: 949110, TxID: fmt.Sprintf("flood%d", i), Disruptive: true})
	}
	d := Evaluate(DefaultPolicy(), s, w, t0.Add(40*24*time.Hour))
	if d.Action != ActionStay || !d.Alarm {
		t.Fatalf("got %+v", d)
	}
}

func TestPolicyCannotBeLoosenedBelowFloor(t *testing.T) {
	p := DefaultPolicy()
	p.MinMonitor = time.Hour
	if err := p.Validate(); err == nil {
		t.Fatal("minimum monitor time below 72 h must be refused")
	}
	p = DefaultPolicy()
	p.MaxFalsePositiveRate = 0.05
	if err := p.Validate(); err == nil {
		t.Fatal("a false positive ceiling above 1 % must be refused")
	}
}

// The evaluator of the installation reads the WAF log first and then streams the edge's access log, one line per
// request of up to 30 days: after SealMatches the window keeps counts, not one entry per request, and decides the
// same as the window that keeps every line.
func TestSealedWindowStreamsTheAccessLog(t *testing.T) {
	build := func(seal bool) *Window {
		w := NewWindow()
		for i := 0; i < 100; i++ {
			w.AddMatch(Match{Rule: 942100, TxID: fmt.Sprintf("r%d", i*7)})
			w.AddMatch(Match{Rule: 949110, TxID: fmt.Sprintf("r%d", i*7), Disruptive: true})
			w.AddMatch(Match{Rule: 949110, TxID: fmt.Sprintf("attack%d", i), Disruptive: true})
		}
		if seal {
			w.SealMatches()
		}
		for i := 0; i < 20000; i++ {
			w.AddAccess(Access{RequestID: fmt.Sprintf("r%d", i), Code: 200, Flags: "-", Upstream: "10.0.0.5:8000", Source: fmt.Sprintf("198.51.100.%d", i%200)})
		}
		for i := 0; i < 100; i++ {
			w.AddAccess(Access{RequestID: fmt.Sprintf("attack%d", i), Code: 403, Flags: "-", Upstream: "-", Source: "203.0.113.9"})
		}
		return w
	}
	sealed, kept := build(true), build(false)
	if len(sealed.access) != 0 {
		t.Fatalf("a sealed window must not keep one entry per request: %d", len(sealed.access))
	}
	for _, s := range []State{state(), {Mode: ModeEnforce, MonitorSince: t0, RuleSet: RuleSetVersion}} {
		a := Evaluate(DefaultPolicy(), s, sealed, t0.Add(96*time.Hour))
		b := Evaluate(DefaultPolicy(), s, kept, t0.Add(96*time.Hour))
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Fatalf("sealed %+v, kept %+v", a, b)
		}
	}
	if d := Evaluate(DefaultPolicy(), state(), sealed, t0.Add(96*time.Hour)); d.Reason != ReasonFalsePositives || d.Allowed != 20000 {
		t.Fatalf("got %+v", d)
	}
}

// The scheduled evaluator restarts the clock with the rule set the WAF runs, so the decision names it.
func TestDecisionNamesTheRuleSet(t *testing.T) {
	for _, s := range []State{state(), {Mode: ModeMonitor, MonitorSince: t0, RuleSet: "old"}, {Mode: ModeEnforce, MonitorSince: t0, RuleSet: RuleSetVersion}} {
		if d := Evaluate(DefaultPolicy(), s, clean(10), t0.Add(96*time.Hour)); d.RuleSet != RuleSetVersion {
			t.Fatalf("decision without the rule set: %+v", d)
		}
	}
}
