// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package traffic

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/gate"
)

// Lines written by the real gate decision log are counted by route, decision
// and hour; a tampered line counts as a chain break (BK-CO22).
func TestGateDecisionLog(t *testing.T) {
	var buf bytes.Buffer
	l := gate.NewJSONDecisionLog(&buf, 16, "genesis")
	now := time.Date(2026, 11, 30, 12, 30, 0, 0, time.UTC)
	for _, r := range []gate.DecisionRecord{
		{At: now, Method: "POST", Route: "pix", Mode: "enforce", Decision: "allow", Status: 200},
		{At: now, Method: "POST", Route: "pix", Mode: "enforce", Decision: "deny", Status: 401, Reason: "proof.MISSING"},
		{At: now.Add(-2 * time.Hour), Method: "GET", Route: "accounts", Mode: "monitor", Decision: "monitor-allow", Status: 200, Reason: "proof.MISSING"},
	} {
		l.Record(r)
	}
	l.Close()
	s := New(true, false)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	for _, ln := range lines {
		s.GateLine(ln)
	}
	g, _ := s.Snapshot(now)
	if g.Total.Allow != 1 || g.Total.Deny != 1 || g.Total.Monitor != 1 || g.ChainBreaks != 0 {
		t.Fatalf("totals %+v breaks %d", g.Total, g.ChainBreaks)
	}
	if g.Routes["pix"].Deny != 1 || g.Routes["accounts"].Monitor != 1 || g.Reasons["proof.MISSING"] != 2 {
		t.Fatalf("routes %+v reasons %v", g.Routes, g.Reasons)
	}
	if len(g.Hours) != 24 || g.Hours[23].Allow != 1 || g.Hours[21].Monitor != 1 {
		t.Fatalf("hours %+v", g.Hours[20:])
	}
	if len(g.Recent) != 2 || g.Recent[0].Decision != "monitor_allow" || g.Recent[1].Reason != "proof.MISSING" {
		t.Fatalf("recent %+v", g.Recent)
	}
	s2 := New(true, false)
	s2.GateLine(lines[0])
	s2.GateLine(strings.Replace(lines[1], `"route":"pix"`, `"route":"pi_"`, 1))
	if g2, _ := s2.Snapshot(now); g2.ChainBreaks != 1 {
		t.Fatalf("tampered line not seen: %d", g2.ChainBreaks)
	}
}

func TestWAFLog(t *testing.T) {
	s := New(false, true)
	for _, l := range []string{
		"2026/11/30 12:00:00 possessio-waf: mode=monitor rule_set=coraza-3.8.1+crs-4.25.0+possessio-1",
		`2026/11/30 12:00:01 possessio-waf rule=942100 severity=critical disruptive=false tx="req-1" path="/v1/login"`,
		`2026/11/30 12:00:01 possessio-waf rule=949110 severity=unknown disruptive=false tx="req-1" path="/v1/login"`,
		"2026/11/30 12:05:00 possessio-waf: mode change monitor -> enforce",
		`2026/11/30 12:06:00 possessio-waf rule=949110 severity=unknown disruptive=true tx="req-2" path="/v1/transfers"`,
	} {
		s.WAFLine(l)
	}
	_, w := s.Snapshot(time.Date(2026, 11, 30, 13, 0, 0, 0, time.UTC))
	if w.Mode != "enforce" || w.Matches == 0 || w.Blocking == 0 || len(w.ModeChanges) != 1 {
		t.Fatalf("%+v", w)
	}
	for _, m := range w.Recent {
		if strings.Contains(m.Rules, "/v1") {
			t.Fatal("paths must not leave the WAF log")
		}
	}
}
