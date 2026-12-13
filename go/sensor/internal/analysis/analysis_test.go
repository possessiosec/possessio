// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package analysis

import (
	"bytes"
	"testing"
	"time"
)

type probe struct {
	now     time.Time
	heap    uint64
	load    float64
	cpus    int
	hasLoad bool
}

func (p *probe) Now() time.Time             { return p.now }
func (p *probe) Heap() uint64               { return p.heap }
func (p *probe) Load() (float64, int, bool) { return p.load, p.cpus, p.hasLoad }
func newProbe() *probe {
	return &probe{now: time.Unix(0, 0), heap: 1 << 20, load: 0.5, cpus: 4, hasLoad: true}
}

const shell = `<?php system($_GET['c']);`

func start(t *testing.T, p *probe, prev State, tier, cfg string) *Controller {
	t.Helper()
	return New(prev, Params{Version: "0.1.0", ConfigSHA: "c1", Tier: tier, Configured: cfg, Probe: p})
}

// NT-22 (BK-N54)
func TestNT22ModeBEvaluatesOnTheHost(t *testing.T) {
	c := start(t, newProbe(), State{}, "modern", "")
	if c.Mode() != ModeHost {
		t.Fatalf("default mode %s", c.Mode())
	}
	c.BeginCycle()
	r := c.Evaluate([]byte(shell))
	if r.NotEvaluated != "" || len(r.Indicators) != 1 || r.Indicators[0] != "exec_fed_by_request" {
		t.Fatalf("got %+v", r)
	}
	if len(c.TakeChanges()) != 0 {
		t.Fatal("no change expected")
	}
}

// NT-23 (BK-N56, BK-N57)
func TestNT23LegacyTierStartsInAWithRecord(t *testing.T) {
	c := start(t, newProbe(), State{}, "legacy-linux", "")
	ch := c.TakeChanges()
	if c.Mode() != ModeCollector || len(ch) != 1 || ch[0].Reason != ReasonLegacyTier || ch[0].From != ModeHost || ch[0].To != ModeCollector {
		t.Fatalf("mode %s changes %+v", c.Mode(), ch)
	}
	c.BeginCycle()
	if r := c.Evaluate([]byte(shell)); r.NotEvaluated != NotEvaluatedModeA || len(r.Indicators) != 0 {
		t.Fatalf("A must not evaluate: %+v", r)
	}
}

func TestConfiguredCollectorMode(t *testing.T) {
	c := start(t, newProbe(), State{}, "modern", ModeCollector)
	if ch := c.TakeChanges(); c.Mode() != ModeCollector || len(ch) != 1 || ch[0].Reason != ReasonConfigured {
		t.Fatalf("got %s %+v", c.Mode(), ch)
	}
}

// NT-24 (BK-N55..N57): each risk falls back once, with its reason.
func TestNT24FallbackReasons(t *testing.T) {
	cases := map[string]func(c *Controller, p *probe){
		ReasonTimeBudget: func(c *Controller, p *probe) {
			c.eval = func(b []byte) []string { p.now = p.now.Add(300 * time.Millisecond); return nil }
		},
		ReasonMemoryBudget: func(c *Controller, p *probe) { p.heap = 49 << 20 },
		ReasonAnalyzerError: func(c *Controller, p *probe) {
			c.eval = func(b []byte) []string { panic("boom") }
		},
	}
	for reason, arrange := range cases {
		p := newProbe()
		c := start(t, p, State{}, "modern", "")
		arrange(c, p)
		c.BeginCycle()
		r := c.Evaluate([]byte(shell)) // must not panic out
		if c.Mode() != ModeCollector {
			t.Errorf("%s: still in %s", reason, c.Mode())
			continue
		}
		ch := c.TakeChanges()
		if len(ch) != 1 || ch[0].Reason != reason || ch[0].Value == "" {
			t.Errorf("%s: changes %+v", reason, ch)
		}
		if reason == ReasonAnalyzerError && len(r.Indicators) != 0 {
			t.Errorf("panic produced indicators")
		}
		c.Evaluate([]byte(shell))
		if len(c.TakeChanges()) != 0 {
			t.Errorf("%s: recorded twice", reason)
		}
	}
	p := newProbe()
	p.load = 9
	c := start(t, p, State{}, "modern", "")
	c.BeginCycle()
	if ch := c.TakeChanges(); c.Mode() != ModeCollector || len(ch) != 1 || ch[0].Reason != ReasonHostLoad {
		t.Fatalf("load: %s %+v", c.Mode(), ch)
	}
}

func TestCycleTimeBudget(t *testing.T) {
	p := newProbe()
	c := start(t, p, State{}, "modern", "")
	c.eval = func(b []byte) []string { p.now = p.now.Add(200 * time.Millisecond); return nil }
	c.BeginCycle()
	for i := 0; i < 30 && c.Mode() == ModeHost; i++ {
		c.Evaluate([]byte("x"))
	}
	if ch := c.TakeChanges(); c.Mode() != ModeCollector || len(ch) != 1 || ch[0].Reason != ReasonTimeBudget {
		t.Fatalf("got %s %+v", c.Mode(), ch)
	}
}

// NT-25 (BK-N55)
func TestNT25PerCycleLimits(t *testing.T) {
	c := start(t, newProbe(), State{}, "modern", "")
	c.BeginCycle()
	done, deferred := 0, 0
	for i := 0; i < 300; i++ {
		switch c.Evaluate([]byte("<?php echo 1;")).NotEvaluated {
		case "":
			done++
		case NotEvaluatedDeferred:
			deferred++
		}
	}
	if done != 200 || deferred != 100 {
		t.Fatalf("done %d deferred %d", done, deferred)
	}
	c.BeginCycle()
	if c.Evaluate([]byte("x")).NotEvaluated != "" {
		t.Fatal("next cycle must start fresh")
	}
	big := bytes.Repeat([]byte("a "), 600<<10) // 1.2 MiB
	if r := c.Evaluate(big); r.NotEvaluated != NotEvaluatedTooLarge {
		t.Fatalf("big: %+v", r)
	}
	c.BeginCycle()
	n := 0
	half := bytes.Repeat([]byte("a "), 256<<10) // 512 KiB
	for i := 0; i < 40; i++ {
		if c.Evaluate(half).NotEvaluated == "" {
			n++
		}
	}
	if n != 32 {
		t.Fatalf("16 MiB per cycle allows 32 files of 512 KiB, got %d", n)
	}
}

// NT-26 (BK-N58)
func TestNT26NoAutomaticReturnToB(t *testing.T) {
	prev := State{Mode: ModeCollector, Reason: ReasonTimeBudget, Version: "0.1.0", ConfigSHA: "c1"}
	c := start(t, newProbe(), prev, "modern", "")
	if c.Mode() != ModeCollector || len(c.TakeChanges()) != 0 {
		t.Fatal("must stay in A without a new record")
	}
	c2 := New(prev, Params{Version: "0.1.0", ConfigSHA: "c2", Tier: "modern", Probe: newProbe()})
	if c2.Mode() != ModeHost {
		t.Fatal("new configuration must retry B")
	}
	c3 := New(prev, Params{Version: "0.2.0", ConfigSHA: "c1", Tier: "modern", Probe: newProbe()})
	if c3.Mode() != ModeHost {
		t.Fatal("new binary must retry B")
	}
	if s := c.State(); s.Mode != ModeCollector || s.Reason != ReasonTimeBudget || s.Version != "0.1.0" {
		t.Fatalf("state %+v", s)
	}
}
