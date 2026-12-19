// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

import (
	"fmt"
	"math"
	"time"
)

// Mode is the state of the model on a listener. There is no automatic way back from enforce (BK-PM9).
type Mode string

const (
	ModeLearn   Mode = "learn"   // no model yet: shapes are logged for learning, nothing is judged
	ModeObserve Mode = "observe" // the model judges and logs what it would refuse; nothing is refused (default)
	ModeEnforce Mode = "enforce" // the model refuses
)

// Policy is the readiness criterion for promotion from observe to enforce, in the mould of the WAF (BK-WAF30..36).
type Policy struct {
	MinObserve          time.Duration // time observing the same model; floor 72 h
	MinRequests         int           // gate-allowed requests judged in the window; floor 1000
	MinSources          int           // distinct sources among them; floor 10
	MaxFalseRefusalRate float64       // would-refuse among gate-allowed requests; ceiling 1 %
	SourceCap           float64       // share of the allowed false refusals one source can fill
	AlarmAfter          time.Duration // observing longer than this without being ready raises an alarm
	MinLearnedRequests  int           // a model learned from fewer requests is refused; floor 1000
	MinLearnedSources   int           // ... or from fewer sources; floor 10
	MaxLearnedShare     float64       // share of the learned requests one source may give; ceiling 20 %
	MinItemSources      int           // corroborated learner: distinct sources an item needs (BK-PM20); 0 reads as 1
}

// DefaultPolicy returns the default policy: 3 days observing the same model, 10 000 requests from 50 sources, at most 0.1 % would-refuse,
// one source fills at most 5 % of that; a model needs 10 000 learned requests from 50 sources.
func DefaultPolicy() Policy {
	return Policy{
		MinObserve:          72 * time.Hour,
		MinRequests:         10000,
		MinSources:          50,
		MaxFalseRefusalRate: 0.001,
		SourceCap:           0.05,
		AlarmAfter:          30 * 24 * time.Hour,
		MinLearnedRequests:  10000,
		MinLearnedSources:   50,
		MaxLearnedShare:     0.05,
		MinItemSources:      3,
	}
}

// Validate refuses a policy looser than the floors.
func (p Policy) Validate() error {
	switch {
	case p.MinObserve < 72*time.Hour:
		return fmt.Errorf("positive: minimum observation %s below 72h", p.MinObserve)
	case p.MinRequests < 1000:
		return fmt.Errorf("positive: minimum requests %d below 1000", p.MinRequests)
	case p.MinSources < 10:
		return fmt.Errorf("positive: minimum sources %d below 10", p.MinSources)
	case p.MaxFalseRefusalRate <= 0 || p.MaxFalseRefusalRate > 0.01:
		return fmt.Errorf("positive: false refusal ceiling %g outside (0, 1 %%]", p.MaxFalseRefusalRate)
	case p.SourceCap <= 0 || p.SourceCap > 0.2:
		return fmt.Errorf("positive: source cap %g outside (0, 20 %%]", p.SourceCap)
	case p.AlarmAfter <= p.MinObserve:
		return fmt.Errorf("positive: alarm after %s must be above the minimum observation", p.AlarmAfter)
	case p.MinLearnedRequests < 1000 || p.MinLearnedSources < 10:
		return fmt.Errorf("positive: a model needs at least 1000 learned requests from 10 sources")
	case p.MaxLearnedShare <= 0 || p.MaxLearnedShare > 0.2:
		return fmt.Errorf("positive: learned share per source %g outside (0, 20 %%]", p.MaxLearnedShare)
	case p.MinItemSources < 0 || p.MinItemSources > p.MinLearnedSources:
		return fmt.Errorf("positive: an item cannot need %d sources when a model needs %d", p.MinItemSources, p.MinLearnedSources)
	}
	return nil
}

// State is what the control plane keeps for the model of one listener.
type State struct {
	Mode         Mode
	Model        string    // fingerprint of the model observed since ObserveSince
	ObserveSince time.Time // when the observation of that model began; zero means never observed
	HoldUntil    time.Time // a human demotion blocks automatic promotion until then
}

// CanBlock says whether the model in force may refuse. It needs enforce, a recorded observation of this very model
// and the minimum observation behind it. A state without an observation never blocks, whatever its mode (BK-PM8).
func CanBlock(p Policy, s State, model string, now time.Time) bool {
	return s.Mode == ModeEnforce && model != "" && s.Model == model && !s.ObserveSince.IsZero() &&
		now.Sub(s.ObserveSince) >= p.MinObserve
}

// KeyMismatch is the decision for a model learned with another key than the one in use: stay, with an alarm. Its
// hashes cannot match, so whatever was observed says nothing about what it would refuse (BK-PM13).
func KeyMismatch() Decision {
	return Decision{Action: ActionStay, Reason: WhyKeyMismatch, Alarm: true}
}

// Window collects, for the observation period, the access log and the would-refuse lines of the model.
type Window struct {
	access map[string]access
	would  map[string]bool
}

type access struct {
	source  string
	allowed bool
}

func NewWindow() *Window { return &Window{access: map[string]access{}, would: map[string]bool{}} }

// AddAccess records one access log line: allowed is the gate's answer (the request reached the backend).
func (w *Window) AddAccess(requestID, source string, allowed bool) {
	w.access[requestID] = access{source, allowed}
}

// AddWould records that the model would refuse (or refused) the request.
func (w *Window) AddWould(requestID string) { w.would[requestID] = true }

type Action string

const (
	ActionStay    Action = "stay"
	ActionPromote Action = "promote" // mode enforce, keeping ObserveSince and Model
	ActionRestart Action = "restart" // mode observe, ObserveSince = now, Model = the model in force
)

type Why string

const (
	WhyReady          Why = "ready"
	WhyTooEarly       Why = "too_early"
	WhyTooFewRequests Why = "too_few_requests"
	WhyTooFewSources  Why = "too_few_sources"
	WhyFalseRefusals  Why = "false_refusals"
	WhyModelChanged   Why = "model_changed"
	WhyNeverObserved  Why = "never_observed"
	WhyHeld           Why = "held_after_demotion"
	WhyEnforcing      Why = "enforcing"
	WhyInvalidPolicy  Why = "invalid_policy"
	WhyLearning       Why = "learning"
	WhyKeyMismatch    Why = "key_mismatch" // the model was learned with another key: it never promotes (BK-PM13)
	WhyAppChanged     Why = "app_changed"  // the application is not the version the model was learned on (BK-PM26)
)

// Decision is the outcome of one evaluation. It carries counts, never request values.
type Decision struct {
	Action        Action  `json:"action"`
	Reason        Why     `json:"reason"`
	Alarm         bool    `json:"alarm"`
	Allowed       int     `json:"allowed"`
	Sources       int     `json:"sources"`
	FalseRefusals float64 `json:"false_refusals"`
	Ceiling       float64 `json:"ceiling"`
}

// Evaluate decides one step for the model in force (its fingerprint). It is pure: the caller applies the action.
// It never demotes enforce to observe on refusal volume, which the attacker controls (BK-PM9). A different model in
// force always goes back to observe with the clock restarted: what was observed is not what would block (BK-PM8).
// Unlike the WAF, a long observation never promotes by itself: it only raises an alarm.
func Evaluate(p Policy, s State, model string, w *Window, now time.Time) Decision {
	if err := p.Validate(); err != nil {
		return Decision{Action: ActionStay, Reason: WhyInvalidPolicy, Alarm: true}
	}
	if model == "" {
		return Decision{Action: ActionStay, Reason: WhyLearning}
	}
	d := w.measure(p)
	if s.Model != model {
		d.Action, d.Reason = ActionRestart, WhyModelChanged
		d.Alarm = s.Mode == ModeEnforce
		return d
	}
	if s.ObserveSince.IsZero() {
		d.Action, d.Reason = ActionRestart, WhyNeverObserved
		return d
	}
	if s.Mode == ModeEnforce {
		// Refused requests never reach the backend, so they are not in Allowed: count every refusal line.
		d.Action, d.Reason = ActionStay, WhyEnforcing
		d.Alarm = float64(len(w.would)) > math.Max(100, 0.01*float64(len(w.access)))
		return d
	}
	age := now.Sub(s.ObserveSince)
	d.Action = ActionStay
	d.Alarm = age >= p.AlarmAfter
	switch {
	case now.Before(s.HoldUntil):
		d.Reason = WhyHeld
	case age < p.MinObserve:
		d.Reason = WhyTooEarly
	case d.Allowed < p.MinRequests:
		d.Reason = WhyTooFewRequests
	case d.Sources < p.MinSources:
		d.Reason = WhyTooFewSources
	case d.FalseRefusals > d.Ceiling:
		d.Reason = WhyFalseRefusals
	default:
		d.Action, d.Reason = ActionPromote, WhyReady
	}
	return d
}

// measure counts would-refuse only on requests the gate allowed: refusing what the gate refused is no false
// refusal, so an attack flood cannot hold the model in observe.
func (w *Window) measure(p Policy) Decision {
	sources := map[string]bool{}
	perSource := map[string]int{}
	allowed := 0
	for id, a := range w.access {
		if !a.allowed {
			continue
		}
		allowed++
		sources[a.source] = true
		if w.would[id] {
			perSource[a.source]++
		}
	}
	ceiling := p.MaxFalseRefusalRate * float64(allowed)
	limit := math.Max(1, math.Ceil(p.SourceCap*ceiling))
	fr := 0.0
	for _, n := range perSource {
		fr += math.Min(float64(n), limit)
	}
	return Decision{Allowed: allowed, Sources: len(sources), FalseRefusals: fr, Ceiling: ceiling}
}
