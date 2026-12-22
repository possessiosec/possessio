// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Route states in automatic promotion (BK-CP84).
const (
	StateManual   = "manual"   // promote: manual, or the route does not learn
	StateEnforced = "enforced" // nothing left to promote
	StateWaiting  = "waiting"  // the clean window is not over yet
	StateBlocked  = "blocked"  // enforcing would break something the operator has to look at
	StatePromoted = "promoted" // promoted in this round
	StateReady    = "ready"    // would be promoted, and automatic promotion is off (BK-CP86)
)

// RouteState is where one route stands in automatic promotion, for the console and the status command.
type RouteState struct {
	App     string    `json:"app"`
	Route   string    `json:"route"`
	State   string    `json:"state"`
	Reason  string    `json:"reason,omitempty"`
	ReadyAt time.Time `json:"readyAt,omitempty"` // earliest moment the window can close
}

// Promotion is the outcome of one round: the next version when something was promoted (nil otherwise), why, and
// the state of every route.
type Promotion struct {
	Next   *Policy      `json:"-"`
	Reason string       `json:"reason,omitempty"`
	States []RouteState `json:"states"`
}

// Hold turns a promotion into a proposal: nothing is stored and the routes that would have been promoted show as
// ready (BK-CP86).
func (p *Promotion) Hold(why string) {
	p.Next, p.Reason = nil, ""
	for i := range p.States {
		if s := &p.States[i]; s.State == StatePromoted {
			s.State, s.Reason = StateReady, s.Reason+"; "+why
		}
	}
}

// pending reports whether automatic promotion still has work on the route.
func pending(r *Route) bool { return r.Enforce == "" || r.Scripts.Mode == ScriptMonitor }

// Promote decides one round of automatic promotion (BK-CP80..CP84). full are the candidates from every event
// read; cut are the candidates with only what was first seen before the attack cutoff (used only when attack is
// true). Outside an attack a route is promoted when the learning window is at least MinDays long, the candidate
// has not changed for QuietDays, MinClients distinct clients loaded its pages and nothing would break. Under attack
// every automatic route that is still learning is promoted at once with what was seen before the cutoff.
func Promote(cur *Policy, full, cut []Candidate, attack bool, now time.Time) (Promotion, error) {
	find := func(cs []Candidate, app, route string) *Candidate {
		for i := range cs {
			if cs[i].App == app && cs[i].Route == route {
				return &cs[i]
			}
		}
		return nil
	}
	next, err := clonePolicy(cur)
	if err != nil {
		return Promotion{}, err
	}
	var out Promotion
	var why []string
	a := cur.Auto
	for i := range next.Apps {
		app := &next.Apps[i]
		for j := range app.Routes {
			r := &app.Routes[j]
			st := RouteState{App: app.ID, Route: r.Prefix}
			switch {
			case r.Promote == "manual" || !r.Learn:
				st.State = StateManual
			case !pending(r):
				st.State = StateEnforced
			case attack:
				c := find(cut, app.ID, r.Prefix)
				applyCandidate(r, c, true)
				st.State, st.Reason = StatePromoted, "under attack: enforced with what was seen before the attack"
				if c == nil {
					st.Reason = "under attack: nothing learned yet, enforced the same-origin baseline"
				} else if len(c.Held) > 0 {
					st.Reason += fmt.Sprintf("; %d item(s) first seen since shortly before the attack left out", len(c.Held))
				}
				why = append(why, app.ID+r.Prefix)
			default:
				c := find(full, app.ID, r.Prefix)
				if c == nil {
					st.State, st.Reason = StateWaiting, "nothing learned yet"
					break
				}
				st.ReadyAt = c.Start.AddDate(0, 0, a.MinDays)
				if q := c.LastChange.AddDate(0, 0, a.QuietDays); q.After(st.ReadyAt) {
					st.ReadyAt = q
				}
				var miss []string
				if now.Before(c.Start.AddDate(0, 0, a.MinDays)) {
					miss = append(miss, fmt.Sprintf("learning for less than %d days", a.MinDays))
				}
				if now.Before(c.LastChange.AddDate(0, 0, a.QuietDays)) {
					miss = append(miss, fmt.Sprintf("candidate changed in the last %d days", a.QuietDays))
				}
				if !c.Ready {
					miss = append(miss, fmt.Sprintf("fewer than %d distinct clients", a.MinClients))
				}
				switch {
				case len(c.Blockers) > 0:
					st.State, st.Reason = StateBlocked, "enforcing would break: "+strings.Join(c.Blockers, "; ")
				case len(miss) > 0:
					st.State, st.Reason = StateWaiting, strings.Join(miss, "; ")
				default:
					applyCandidate(r, c, false)
					st.State = StatePromoted
					st.Reason = fmt.Sprintf("clean window: %d days learning, %d days unchanged, %d+ clients", a.MinDays, a.QuietDays, a.MinClients)
					why = append(why, app.ID+r.Prefix)
				}
			}
			out.States = append(out.States, st)
		}
	}
	sort.Slice(out.States, func(i, j int) bool {
		if out.States[i].App != out.States[j].App {
			return out.States[i].App < out.States[j].App
		}
		return out.States[i].Route < out.States[j].Route
	})
	if len(why) > 0 {
		out.Next = next
		mode := "clean window"
		if attack {
			mode = "under attack"
		}
		out.Reason = "automatic promotion (" + mode + "): " + strings.Join(why, ", ")
	}
	return out, nil
}

// applyCandidate turns the route to enforce with the candidate. Under attack a path seen with several digests
// before the cutoff keeps all of them: they were all served before the attack.
func applyCandidate(r *Route, c *Candidate, attack bool) {
	if r.Enforce == "" {
		if c != nil {
			r.Enforce = c.Policy
		} else {
			r.Enforce = Baseline()
		}
		r.ReportOnly = ""
	}
	if r.Scripts.Mode != ScriptMonitor {
		return
	}
	approved := map[string][]string{}
	for k, v := range r.Scripts.Approved {
		approved[k] = append([]string(nil), v...)
	}
	add := func(m map[string][]string) {
		for path, ds := range m {
			have := map[string]bool{}
			for _, d := range approved[path] {
				have[d] = true
			}
			for _, d := range ds {
				if !have[d] {
					approved[path] = append(approved[path], d)
				}
			}
		}
	}
	if c != nil {
		add(c.Scripts)
		if attack {
			add(c.Conflict)
		}
	}
	if len(approved) > 0 {
		r.Scripts.Approved = approved
	}
	r.Scripts.Mode = ScriptEnforce
}

// WithDenied returns a copy of the policy with the digests added to DeniedScripts, or nil when none is new
// (BK-CP92).
func WithDenied(cur *Policy, digests []string) (*Policy, error) {
	have := map[string]bool{}
	for _, d := range cur.DeniedScripts {
		have[d] = true
	}
	next, err := clonePolicy(cur)
	if err != nil {
		return nil, err
	}
	added := false
	for _, d := range digests {
		if digestRE.MatchString(d) && !have[d] {
			have[d] = true
			next.DeniedScripts = append(next.DeniedScripts, d)
			added = true
		}
	}
	if !added {
		return nil, nil
	}
	return next, nil
}

// clonePolicy is a deep copy through JSON (policies are small and read rarely).
func clonePolicy(p *Policy) (*Policy, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var out Policy
	if err := decodeStrict(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
