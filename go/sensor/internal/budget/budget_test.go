// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package budget

import (
	"bytes"
	"io"
	"testing"
	"time"
)

type fakeClock struct {
	now   time.Time
	slept time.Duration
}

func (c *fakeClock) Now() time.Time { return c.now }
func (c *fakeClock) Sleep(d time.Duration) {
	if d > 0 {
		c.slept += d
		c.now = c.now.Add(d)
	}
}

// NT-05 (BK-N22): reading 3 MiB at 1 MiB/s never finishes faster than the budget.
func TestNT05ReadBudgetIsNeverExceeded(t *testing.T) {
	clk := &fakeClock{now: time.Unix(0, 0)}
	l := NewLimiter(1<<20, clk)
	r := l.Reader(bytes.NewReader(make([]byte, 3<<20)))
	n, err := io.Copy(io.Discard, r)
	if err != nil || n != 3<<20 {
		t.Fatalf("copy: %d %v", n, err)
	}
	if clk.slept < 2*time.Second {
		t.Fatalf("slept %v, want at least 2s for 3 MiB at 1 MiB/s", clk.slept)
	}
	if clk.slept > 3*time.Second {
		t.Fatalf("slept %v, more than the budget requires", clk.slept)
	}
}

func TestUnlimitedLimiterNeverSleeps(t *testing.T) {
	clk := &fakeClock{now: time.Unix(0, 0)}
	l := NewLimiter(0, clk)
	if _, err := io.Copy(io.Discard, l.Reader(bytes.NewReader(make([]byte, 1<<20)))); err != nil {
		t.Fatal(err)
	}
	if clk.slept != 0 {
		t.Fatalf("slept %v with no budget", clk.slept)
	}
}

func TestIdleTimeIsNotBankedAsBurst(t *testing.T) {
	clk := &fakeClock{now: time.Unix(0, 0)}
	l := NewLimiter(1<<20, clk)
	l.Wait(1 << 20)
	clk.now = clk.now.Add(time.Hour) // idle for an hour
	before := clk.slept
	l.Wait(1 << 20)
	l.Wait(1 << 20)
	if clk.slept-before < time.Second {
		t.Fatalf("idle time was banked: slept only %v for 2 MiB", clk.slept-before)
	}
}
