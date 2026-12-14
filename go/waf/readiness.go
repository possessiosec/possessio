// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// RuleSetVersion names the rule set this build runs: engine, CRS and the local directives of config.go. Change the
// last part when Directives changes, so a running monitor restarts its clock (BK-WAF36).
const RuleSetVersion = "coraza-3.8.1+crs-4.25.0+possessio-6"

// Policy is the readiness criterion for the automatic promotion from monitor to enforce (S-0021, BK-WAF30..WAF36).
type Policy struct {
	RuleSet              string        // version of the rule set the WAF runs now (CRS version + local rules)
	MinMonitor           time.Duration // time in monitor before promotion; floor 72 h
	MinRequests          int           // gate-allowed requests seen in the window
	MinSources           int           // distinct sources among them
	MaxFalsePositiveRate float64       // would-block among gate-allowed requests; ceiling 1 %
	SourceCap            float64       // share of the allowed false positives one source can fill
	Expiry               time.Duration // monitor turns into enforce when it passes (S-0003, ≤ 30 days)
	AlarmBefore          time.Duration // alarm this long before the expiry
}

// DefaultPolicy is the reference criterion: 3 days, 10 000 requests from 50 sources, at most 0.1 % false positives,
// one source fills at most 5 % of that, monitor expires in 30 days with an alarm 3 days before.
func DefaultPolicy() Policy {
	return Policy{
		RuleSet:              RuleSetVersion,
		MinMonitor:           72 * time.Hour,
		MinRequests:          10000,
		MinSources:           50,
		MaxFalsePositiveRate: 0.001,
		SourceCap:            0.05,
		Expiry:               30 * 24 * time.Hour,
		AlarmBefore:          3 * 24 * time.Hour,
	}
}

// Validate refuses a policy looser than the floors of S-0021.
func (p Policy) Validate() error {
	switch {
	case p.RuleSet == "":
		return fmt.Errorf("waf: policy without rule set version")
	case p.MinMonitor < 72*time.Hour:
		return fmt.Errorf("waf: minimum monitor %s below 72h", p.MinMonitor)
	case p.MinRequests < 1000:
		return fmt.Errorf("waf: minimum requests %d below 1000", p.MinRequests)
	case p.MinSources < 10:
		return fmt.Errorf("waf: minimum sources %d below 10", p.MinSources)
	case p.MaxFalsePositiveRate <= 0 || p.MaxFalsePositiveRate > 0.01:
		return fmt.Errorf("waf: false positive ceiling %g outside (0, 1 %%]", p.MaxFalsePositiveRate)
	case p.SourceCap <= 0 || p.SourceCap > 0.2:
		return fmt.Errorf("waf: source cap %g outside (0, 20 %%]", p.SourceCap)
	case p.Expiry <= p.MinMonitor || p.Expiry > 30*24*time.Hour:
		return fmt.Errorf("waf: expiry %s must be above the minimum monitor and at most 30 days", p.Expiry)
	case p.AlarmBefore <= 0 || p.AlarmBefore >= p.Expiry:
		return fmt.Errorf("waf: alarm lead %s invalid", p.AlarmBefore)
	}
	return nil
}

// State is what the control plane keeps for one listener.
type State struct {
	Mode         Mode
	MonitorSince time.Time
	RuleSet      string    // rule set version in force since MonitorSince
	HoldUntil    time.Time // a human demotion blocks automatic promotion until then (BK-WAF35)
}

// Window collects access log lines and WAF matches of the observation period.
//
// Before SealMatches it keeps every line and the order of the two logs does not matter. After it, no match may be
// added and AddAccess only counts: the access log of up to 30 days streams through without one entry per request.
type Window struct {
	access  map[string]Access
	matches map[string][]Match
	sealed  bool
	sum     tally // what sealed AddAccess counted
}

// tally is what measure needs from the access log, kept as counts.
type tally struct {
	lines     int // access lines, allowed or not
	allowed   int // gate-allowed requests
	sources   map[string]bool
	perSource map[string]int // gate-allowed requests that would have been blocked, per source
	perRule   map[int]int
}

func newTally() tally {
	return tally{sources: map[string]bool{}, perSource: map[string]int{}, perRule: map[int]int{}}
}

func NewWindow() *Window {
	return &Window{access: map[string]Access{}, matches: map[string][]Match{}, sum: newTally()}
}

func (w *Window) lines() int { return len(w.access) + w.sum.lines }

func (w *Window) AddAccess(a Access) {
	if !w.sealed {
		w.access[a.RequestID] = a
		return
	}
	w.sum.add(a, w.matches[a.RequestID])
}

// AddMatch records a WAF match. After SealMatches it is ignored: the counts already taken would be wrong.
func (w *Window) AddMatch(m Match) {
	if w.sealed {
		return
	}
	w.matches[m.TxID] = append(w.matches[m.TxID], m)
}

// SealMatches ends the WAF log: from now on AddAccess counts the line and forgets it.
func (w *Window) SealMatches() {
	if w.sealed {
		return
	}
	w.sealed = true
	for _, a := range w.access {
		w.sum.add(a, w.matches[a.RequestID])
	}
	w.access = map[string]Access{}
}

func (t *tally) add(a Access, ms []Match) {
	t.lines++
	if !a.GateAllowed() {
		return
	}
	t.allowed++
	t.sources[a.Source] = true
	if !anyBlocking(ms) {
		return
	}
	t.perSource[a.Source]++
	for _, m := range ms {
		if m.Rule != ruleInboundAnomaly && m.Rule != ruleInboundAnomalyPhase {
			t.perRule[m.Rule]++
		}
	}
}

// counts sums the kept lines and what sealed AddAccess counted.
func (w *Window) counts() tally {
	t := newTally()
	for _, a := range w.access {
		t.add(a, w.matches[a.RequestID])
	}
	t.lines += w.sum.lines
	t.allowed += w.sum.allowed
	for k := range w.sum.sources {
		t.sources[k] = true
	}
	for k, v := range w.sum.perSource {
		t.perSource[k] += v
	}
	for k, v := range w.sum.perRule {
		t.perRule[k] += v
	}
	return t
}

type Action string

const (
	ActionStay    Action = "stay"
	ActionPromote Action = "promote" // write {"mode":"enforce"} to the mode file of possessio-waf
	ActionRestart Action = "restart" // stay in monitor and start the clock again (MonitorSince = now)
)

type Reason string

const (
	ReasonReady          Reason = "ready"
	ReasonTooEarly       Reason = "too_early"
	ReasonTooFewRequests Reason = "too_few_requests"
	ReasonTooFewSources  Reason = "too_few_sources"
	ReasonFalsePositives Reason = "false_positives"
	ReasonRuleSetChanged Reason = "rule_set_changed"
	ReasonHeld           Reason = "held_after_demotion"
	ReasonExpired        Reason = "monitor_expired"
	ReasonEnforcing      Reason = "enforcing"
	ReasonInvalidPolicy  Reason = "invalid_policy"
)

// Decision is the outcome of one evaluation. Counts never carry request values.
type Decision struct {
	Action         Action
	Reason         Reason
	Alarm          bool
	Allowed        int     // gate-allowed requests in the window
	Sources        int     // distinct sources among them
	FalsePositives float64 // would-block among them, after the per-source cap
	Ceiling        float64 // allowed false positives (MaxFalsePositiveRate × Allowed)
	RuleSet        string  // rule set of the policy: the scheduled evaluator restarts the clock with it
	TopRules       []int   // CRS rules that contributed most to the false positives, for tuning
}

// Evaluate decides one step. It is pure: the caller applies the action and records it (S-0006 audit).
// It never demotes enforce to monitor: refusal volume at the WAF is attacker controlled (ST-137).
func Evaluate(p Policy, s State, w *Window, now time.Time) Decision {
	if err := p.Validate(); err != nil {
		return Decision{Action: ActionStay, Reason: ReasonInvalidPolicy, Alarm: true}
	}
	d := w.measure(p)
	d.RuleSet = p.RuleSet
	if s.Mode == ModeEnforce {
		d.Action, d.Reason = ActionStay, ReasonEnforcing
		if s.RuleSet != p.RuleSet {
			// A new rule set in enforce goes through the canary of S-0012, not back to monitor.
			d.Reason, d.Alarm = ReasonRuleSetChanged, true
		}
		blocked := 0
		for _, ms := range w.matches {
			if anyBlocking(ms) {
				blocked++
			}
		}
		if float64(blocked) > math.Max(100, 0.01*float64(w.lines())) {
			d.Alarm = true
		}
		return d
	}
	if s.RuleSet != p.RuleSet {
		d.Action, d.Reason = ActionRestart, ReasonRuleSetChanged
		return d
	}
	age := now.Sub(s.MonitorSince)
	if age >= p.Expiry {
		d.Action, d.Reason, d.Alarm = ActionPromote, ReasonExpired, true
		return d
	}
	d.Action = ActionStay
	d.Alarm = age >= p.Expiry-p.AlarmBefore
	switch {
	case now.Before(s.HoldUntil):
		d.Reason = ReasonHeld
	case age < p.MinMonitor:
		d.Reason = ReasonTooEarly
	case d.Allowed < p.MinRequests:
		d.Reason = ReasonTooFewRequests
	case d.Sources < p.MinSources:
		d.Reason = ReasonTooFewSources
	case d.FalsePositives > d.Ceiling:
		d.Reason = ReasonFalsePositives
	default:
		d.Action, d.Reason = ActionPromote, ReasonReady
	}
	return d
}

func anyBlocking(ms []Match) bool {
	for _, m := range ms {
		if m.Blocking() {
			return true
		}
	}
	return false
}

// measure counts would-block matches only on requests the gate allowed: a block of a request the gate refused, or
// of one never logged, cannot be a false positive on legitimate traffic (an attack flood does not hold monitor).
func (w *Window) measure(p Policy) Decision {
	t := w.counts()
	sources, perSource, perRule, allowed := t.sources, t.perSource, t.perRule, t.allowed
	ceiling := p.MaxFalsePositiveRate * float64(allowed)
	limit := math.Max(1, math.Ceil(p.SourceCap*ceiling))
	fp := 0.0
	for _, n := range perSource {
		fp += math.Min(float64(n), limit)
	}
	rules := make([]int, 0, len(perRule))
	for r := range perRule {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool {
		if perRule[rules[i]] != perRule[rules[j]] {
			return perRule[rules[i]] > perRule[rules[j]]
		}
		return rules[i] < rules[j]
	})
	if len(rules) > 10 {
		rules = rules[:10]
	}
	return Decision{Allowed: allowed, Sources: len(sources), FalsePositives: fp, Ceiling: ceiling, TopRules: rules}
}
