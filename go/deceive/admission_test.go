// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package deceive

import (
	"testing"
	"time"
)

func scan(d *Diversion, src string, n int) Verdict {
	var v Verdict
	for i := range n {
		v = d.Decide(GateEvent{Route: "/r", Source: src, Session: "s-" + src, Path: "/r/p" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Outcome: UnknownRoute})
	}
	return v
}

// TestAdmissionNoiseIsBlockedTargetedIsCaged (BK-Z70, BK-Z71, ST-686): a varredura sozinha vira bloqueio da origem; o ataque
// dirigido e a isca vão para a jaula; sem a política, a varredura ainda é desviada como antes.
func TestAdmissionNoiseIsBlockedTargetedIsCaged(t *testing.T) {
	ck := &clk{time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
	room := true
	old := enforcing(t, ck, &room)
	if v := scan(old, "scanner", 25); v.Action != Divert {
		t.Fatalf("without admission a scan is still diverted: %v", v)
	}
	d := enforcing(t, ck, &room)
	d.SetAdmission(DefaultAdmissionPolicy())
	if v := scan(d, "scanner", 25); v.Action != Block {
		t.Fatalf("scan: %v", v)
	}
	if v := d.Decide(GateEvent{Route: "/r", Source: "scanner", Session: "s2", Path: "/r", Outcome: JTIReplay}); v.Action != Block {
		t.Fatalf("blocked source got %v", v)
	}
	if d.Blocked("noise") != 1 {
		t.Fatalf("noise count %d", d.Blocked("noise"))
	}
	if v := d.Decide(GateEvent{Route: "/r", Source: "targeted", Session: "t1", Path: "/r", Outcome: JTIReplay}); v.Action != Divert {
		t.Fatalf("targeted: %v", v)
	}
	p := DefaultAdmissionPolicy()
	p.BadSource = func(s string) bool { return s == "bad" || s == "bad-canary" }
	d.SetAdmission(p)
	if v := d.Decide(GateEvent{Route: "/r", Source: "bad", Session: "b1", Path: "/r", Outcome: JTIReplay}); v.Action != Block {
		t.Fatalf("bad reputation: %v", v)
	}
	if v := d.Decide(GateEvent{Route: "/r", Source: "bad-canary", Session: "b2", Path: "/r", Outcome: CanaryUsed}); v.Action != Divert {
		t.Fatalf("canary use is always caged: %v", v)
	}
	ck.now = ck.now.Add(2 * time.Hour)
	if v := d.Decide(GateEvent{Route: "/r", Source: "scanner", Session: "s3", Path: "/r", Outcome: JTIReplay}); v.Action != Divert {
		t.Fatalf("block did not expire: %v", v)
	}
}

// TestAdmissionCageHasACap (BK-Z72, ST-685): passou do teto de sessões presas, o próximo é bloqueado; vaga livre, entra.
func TestAdmissionCageHasACap(t *testing.T) {
	ck := &clk{time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
	room := true
	d := enforcing(t, ck, &room)
	p := DefaultAdmissionPolicy()
	p.MaxCaged = 2
	d.SetAdmission(p)
	for _, s := range []string{"a", "b"} {
		if v := d.Decide(GateEvent{Route: "/r", Source: s, Session: s, Path: "/r", Outcome: JTIReplay}); v.Action != Divert {
			t.Fatalf("%s: %v", s, v)
		}
	}
	if v := d.Decide(GateEvent{Route: "/r", Source: "c", Session: "c", Path: "/r", Outcome: JTIReplay}); v.Action != Block || d.Blocked("full") != 1 {
		t.Fatalf("full cage: %v", v)
	}
	if v := d.Decide(GateEvent{Route: "/r", Source: "a", Session: "a", Path: "/r", Outcome: Valid}); v.Action != Divert {
		t.Fatalf("caged session must stay caged: %v", v)
	}
	ck.now = ck.now.Add(2 * time.Minute) // as sessões presas vencem (maxSession 1 min)
	if v := d.Decide(GateEvent{Route: "/r", Source: "c", Session: "c", Path: "/r", Outcome: JTIReplay}); v.Action != Divert {
		t.Fatalf("a freed seat was not used: %v", v)
	}
}

// TestExpelBlocksTheSource (BK-Z74, ST-685): a zona expulsa quem parou de ensinar; a origem vira bloqueio e a sessão some.
func TestExpelBlocksTheSource(t *testing.T) {
	ck := &clk{time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
	room := true
	d := enforcing(t, ck, &room)
	d.SetAdmission(DefaultAdmissionPolicy())
	v := d.Decide(GateEvent{Route: "/r", Source: "x", Session: "x", Path: "/r", Outcome: JTIReplay})
	if !d.Expel(v.Session, ExpelStale) || d.Expelled(ExpelStale) != 1 || d.Expel("unknown", ExpelStale) {
		t.Fatal("expel")
	}
	if got := d.Active("/r", "x"); got.Action != Normal {
		t.Fatalf("expelled session still in the zone: %v", got)
	}
	if got := d.Decide(GateEvent{Route: "/r", Source: "x", Session: "x", Path: "/r", Outcome: Valid}); got.Action != Block {
		t.Fatalf("expelled source not blocked: %v", got)
	}
	d.Release("x", "op")
	if got := d.Decide(GateEvent{Route: "/r", Source: "x", Session: "x", Path: "/r", Outcome: Valid}); got.Action != Normal {
		t.Fatalf("operator release must win: %v", got)
	}
}
