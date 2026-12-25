// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package collectorlog

import (
	"testing"
	"time"
)

// BK-CO45: the outbound lock and the healer, from the lines the reference collector writes.
func TestContainmentFollowsReports(t *testing.T) {
	s := NewStore()
	view := func() *Containment { return s.Snapshot(t0.Add(time.Minute), time.Minute).Hosts[0].Containment }
	feed(s, hb("web", 1, 0, ""), fenceLine(2, time.Second, `"event":"fence_command","fence_result":"ok","action":"apply","port":8080`))
	if c := view(); c != nil {
		t.Fatalf("an inbound rule shown as containment: %+v", c)
	}
	seq := 2
	step := func(body, want string) {
		t.Helper()
		seq++
		feed(s, fenceLine(seq, time.Duration(seq)*time.Second, body))
		c := view()
		if c == nil || c.Egress != want {
			t.Fatalf("after %s: %+v, want %s", body, c, want)
		}
	}
	// The plan of an outbound lock lists connections as objects; the line must not be lost.
	step(`"event":"fence_command","fence_result":"ok","action":"simulate","port":0,"capability":"egress","command_seq":4,"plan_hash":"aa","would_block":[{"dst":"192.0.2.7","port":443,"proto":"tcp","kind":"internet"}]`, FencePlanned)
	snap := s.Snapshot(t0.Add(time.Minute), time.Minute)
	if snap.BadLines != 0 || snap.Hosts[0].LastCommandSeq != 4 || snap.Hosts[0].Events[0].WouldBlock[0] != "192.0.2.7" {
		t.Fatalf("plan line: bad=%d %+v", snap.BadLines, snap.Hosts[0].Events[0])
	}
	step(`"event":"fence_command","fence_result":"ok","action":"apply","capability":"egress"`, FenceAwaitingConfirm)
	step(`"event":"rolled_back","alarm":"fence_rolled_back","reason":"health","capability":"egress"`, "rolled_back")
	step(`"event":"fence_command","fence_result":"ok","action":"apply","capability":"egress"`, FenceAwaitingConfirm)
	step(`"event":"fence_command","fence_result":"ok","action":"confirm","capability":"egress"`, FenceInForce)
	step(`"event":"fence_command","fence_result":"ok","action":"simulate","capability":"egress"`, FenceInForce)
	step(`"event":"fence_command","alarm":"fence_refused","reason":"replay","capability":"egress"`, FenceInForce)
	step(`"event":"egress_learned","egress_phase":"apply","egress_dests":9`, FenceInForce)
	step(`"event":"egress_blocked","alarm":"egress_blocked","blocked":[{"kind":"block","dst":"192.0.2.7","port":443,"proto":"tcp","count":3},{"kind":"dns","dst":"192.0.2.53","port":53,"proto":"udp","count":9},{"dst":"","count":1},{"dst":"x","count":-4}]`, FenceInForce)
	step(`"event":"egress_blocked","alarm":"egress_blocked","blocked":[{"kind":"block","dst":"192.0.2.7","port":443,"proto":"tcp","count":10}]`, FenceInForce)
	c := view()
	if c.Refusals != 1 || c.Rollbacks != 1 || c.Phase != "apply" || c.Dests != 9 || c.BlockedTotal != 22 || len(c.Blocked) != 2 ||
		c.Blocked[0].Dst != "192.0.2.7" || c.Blocked[0].Count != 13 || c.Heal != "" {
		t.Fatalf("%+v", c)
	}
	step(`"event":"cleared","alarm":"fence_cleared","capability":"egress"`, FenceNone)

	step(`"event":"heal_command","heal_result":"ok","action":"simulate","frozen":false,"heal_events":[{"root":"/var/www","path":"a.php","action":"quarantine","result":"done"}]`, FenceNone)
	if c := view(); c.Heal != "watching" || c.Acted != 0 || !c.Files[0].Simulated {
		t.Fatalf("a simulation counted as done: %+v", c)
	}
	step(`"event":"heal_command","heal_result":"ok","action":"freeze","frozen":true,"heal_events":[{"root":"/var/www","path":"a.php","action":"quarantine","result":"done"},{"root":"/var/www","path":"b.php","action":"restore","result":"failed"}]`, FenceNone)
	if c := view(); c.Heal != "frozen" || c.Acted != 1 || len(c.Files) != 3 || c.Files[0].Path != "b.php" {
		t.Fatalf("freeze: %+v", c)
	}
	step(`"event":"heal_local_thaw","alarm":"heal_thawed_locally","heal_result":"ok","frozen":false`, FenceNone)
	if c := view(); c.Heal != "watching" {
		t.Fatalf("thaw: %+v", c)
	}
}

// The state of one host has a ceiling whatever it reports.
func TestContainmentIsBounded(t *testing.T) {
	s := NewStore()
	feed(s, hb("web", 1, 0, ""))
	for i := 0; i < maxBlockedDests+20; i++ {
		feed(s, fenceLine(2+i, time.Second, `"event":"egress_blocked","blocked":[{"kind":"block","dst":"d`+itoa(i)+`","port":1,"proto":"tcp","count":1}],"alarm":"egress_blocked"`),
			fenceLine(2+i, time.Second, `"event":"heal_cycle","frozen":true,"heal_events":[{"path":"p","action":"restore","result":"done"}]`))
	}
	c := s.Snapshot(t0, time.Minute).Hosts[0].Containment
	if len(c.Blocked) != maxBlockedDests || c.BlockedTotal != maxBlockedDests+20 || len(c.Files) != maxHealFiles || c.Acted != maxBlockedDests+20 {
		t.Fatalf("blocked %d of %d, files %d, acted %d", len(c.Blocked), c.BlockedTotal, len(c.Files), c.Acted)
	}
}
