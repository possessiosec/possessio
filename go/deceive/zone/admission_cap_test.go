// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"testing"
	"time"
)

// BK-Z74: with the shape memory full, a shape the zone has not stored counts as repeated, so a session that keeps
// exploring leaves after StaleRequests and StaleAfter like one that repeats (Labyrinth.saturated_counts_as_stale).
func TestStaleShapeMemoryFull(t *testing.T) {
	a := ZoneAdmission{MaxLive: 1, MaxWallPerMinute: time.Second, StaleRequests: 3, StaleAfter: time.Minute, MaxShapes: 2}
	t0 := time.Unix(1_800_000_000, 0)
	s := NewSessionState("s", "198.51.100.7", t0)
	if s.stale("GET /a", t0, a) || s.stale("GET /b", t0, a) {
		t.Fatal("a new shape that fits never makes the session leave")
	}
	later := t0.Add(2 * time.Minute)
	for i, shape := range []string{"GET /c", "GET /d"} {
		if s.stale(shape, later, a) {
			t.Fatalf("request %d: needs StaleRequests in a row", i)
		}
	}
	if !s.stale("GET /e", later, a) {
		t.Fatal("unseen shapes past the memory count as repeated: the session leaves")
	}
}

// A new shape that fits resets the run, so the time rule alone never expels.
func TestStaleNeedsBoth(t *testing.T) {
	a := ZoneAdmission{MaxLive: 1, MaxWallPerMinute: time.Second, StaleRequests: 2, StaleAfter: time.Hour, MaxShapes: 8}
	t0 := time.Unix(1_800_000_000, 0)
	s := NewSessionState("s", "198.51.100.7", t0)
	s.stale("GET /a", t0, a)
	for i := 0; i < 5; i++ {
		if s.stale("GET /a", t0.Add(time.Minute), a) {
			t.Fatal("count without the time never expels")
		}
	}
}
