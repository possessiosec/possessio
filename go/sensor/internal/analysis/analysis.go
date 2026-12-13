// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package analysis decides where web code indicators run: on the host (mode
// B, the default) within a budget, or in the collector (mode A). It falls
// back from B to A by itself and records why (BK-N54..N58).
package analysis

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"possessio/sensor/internal/indicators"
)

// Modes.
const (
	ModeHost      = "host"      // B
	ModeCollector = "collector" // A
)

// Fallback reasons (BK-N57).
const (
	ReasonLegacyTier    = "legacy_tier"
	ReasonAnalyzerError = "analyzer_error"
	ReasonTimeBudget    = "time_budget"
	ReasonMemoryBudget  = "memory_budget"
	ReasonHostLoad      = "host_load"
	ReasonConfigured    = "configured"
)

// Why a file was not evaluated on the host.
const (
	NotEvaluatedModeA    = "mode_a"
	NotEvaluatedDeferred = "deferred"
	NotEvaluatedTooLarge = "too_large"
)

// Limits of BK-N55.
type Limits struct {
	MaxFiles int
	MaxBytes int64
	MaxFile  int64
	PerFile  time.Duration
	PerCycle time.Duration
	HeapMax  uint64
}

// DefaultLimits are the values of BK-N55 and BK-N56.
var DefaultLimits = Limits{MaxFiles: 200, MaxBytes: 16 << 20, MaxFile: 1 << 20, PerFile: 250 * time.Millisecond, PerCycle: 5 * time.Second, HeapMax: 48 << 20}

// Probe measures the host; injectable for tests.
type Probe interface {
	Now() time.Time
	Heap() uint64
	Load() (load1 float64, cpus int, ok bool)
}

// State is persisted in the state directory.
type State struct {
	Mode      string `json:"mode"`
	Reason    string `json:"reason,omitempty"`
	Value     string `json:"value,omitempty"`
	Version   string `json:"version"`
	ConfigSHA string `json:"config_sha256"`
}

// Change is one recorded fallback.
type Change struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Reason string `json:"reason"`
	Value  string `json:"value"`
}

// Result of one file.
type Result struct {
	Indicators   []string `json:"indicators,omitempty"`
	NotEvaluated string   `json:"not_evaluated,omitempty"`
}

// Params of New.
type Params struct {
	Version, ConfigSHA, Tier string
	Configured               string // "" or ModeHost means B; ModeCollector forces A
	Probe                    Probe
	Limits                   *Limits
}

// Controller is not safe for concurrent use.
type Controller struct {
	st       State
	lim      Limits
	probe    Probe
	eval     func([]byte) []string
	changes  []Change
	files    int
	bytes    int64
	cycleDur time.Duration
}

// New restores the previous state; it stays in A only while the binary and
// the configuration are the same as when it fell back (BK-N58).
func New(prev State, p Params) *Controller {
	c := &Controller{lim: DefaultLimits, probe: p.Probe, eval: indicators.Evaluate}
	if p.Limits != nil {
		c.lim = *p.Limits
	}
	if c.probe == nil {
		c.probe = RealProbe{}
	}
	c.st = State{Mode: ModeHost, Version: p.Version, ConfigSHA: p.ConfigSHA}
	switch {
	case p.Configured == ModeCollector:
		c.fallback(ReasonConfigured, "code_analysis=collector", prev)
	case strings.HasPrefix(p.Tier, "legacy"):
		c.fallback(ReasonLegacyTier, p.Tier, prev)
	case prev.Mode == ModeCollector && prev.Version == p.Version && prev.ConfigSHA == p.ConfigSHA:
		c.st.Mode, c.st.Reason, c.st.Value = ModeCollector, prev.Reason, prev.Value
	}
	return c
}

// fallback moves to A; it is recorded unless prev already recorded the same
// fallback for this binary and configuration.
func (c *Controller) fallback(reason, value string, prev State) {
	if c.st.Mode == ModeCollector {
		return
	}
	c.st.Mode, c.st.Reason, c.st.Value = ModeCollector, reason, value
	if prev.Mode == ModeCollector && prev.Reason == reason && prev.Version == c.st.Version && prev.ConfigSHA == c.st.ConfigSHA {
		return
	}
	c.changes = append(c.changes, Change{From: ModeHost, To: ModeCollector, Reason: reason, Value: value})
}

func (c *Controller) fail(reason, value string) { c.fallback(reason, value, State{}) }

// Mode is the current mode.
func (c *Controller) Mode() string { return c.st.Mode }

// State to persist and to report in heartbeats.
func (c *Controller) State() State { return c.st }

// TakeChanges returns the fallbacks to record as events, once.
func (c *Controller) TakeChanges() []Change {
	ch := c.changes
	c.changes = nil
	return ch
}

// BeginCycle resets per-cycle budgets and checks host load.
func (c *Controller) BeginCycle() {
	c.files, c.bytes, c.cycleDur = 0, 0, 0
	if c.st.Mode != ModeHost {
		return
	}
	if l, cpus, ok := c.probe.Load(); ok && cpus > 0 && l > 2*float64(cpus) {
		c.fail(ReasonHostLoad, fmt.Sprintf("load1=%.2f cpus=%d", l, cpus))
	}
}

// Evaluate runs the indicators on one file's content in mode B.
func (c *Controller) Evaluate(content []byte) (res Result) {
	if c.st.Mode != ModeHost {
		return Result{NotEvaluated: NotEvaluatedModeA}
	}
	if int64(len(content)) > c.lim.MaxFile {
		return Result{NotEvaluated: NotEvaluatedTooLarge}
	}
	if c.files >= c.lim.MaxFiles || c.bytes+int64(len(content)) > c.lim.MaxBytes {
		return Result{NotEvaluated: NotEvaluatedDeferred}
	}
	c.files++
	c.bytes += int64(len(content))
	start := c.probe.Now()
	defer func() {
		if r := recover(); r != nil {
			c.fail(ReasonAnalyzerError, fmt.Sprint(r))
			res = Result{NotEvaluated: NotEvaluatedModeA}
			return
		}
		d := c.probe.Now().Sub(start)
		c.cycleDur += d
		switch {
		case d > c.lim.PerFile:
			c.fail(ReasonTimeBudget, "file="+d.String())
		case c.cycleDur > c.lim.PerCycle:
			c.fail(ReasonTimeBudget, "cycle="+c.cycleDur.String())
		}
		if h := c.probe.Heap(); h > c.lim.HeapMax {
			c.fail(ReasonMemoryBudget, fmt.Sprintf("heap=%d", h))
		}
	}()
	return Result{Indicators: c.eval(content)}
}

// RealProbe reads the clock, the Go heap and the host load average.
type RealProbe struct{}

// Now is the wall clock.
func (RealProbe) Now() time.Time { return time.Now() }

// Heap is the live Go heap.
func (RealProbe) Heap() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// Load is the one-minute load average where the platform has one.
func (RealProbe) Load() (float64, int, bool) {
	l, ok := loadAvg()
	return l, runtime.NumCPU(), ok
}
