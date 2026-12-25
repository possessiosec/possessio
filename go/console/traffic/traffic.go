// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package traffic is what the console shows of the gate and the WAF (S-0041,
// BK-CO22): counts read from the gate's chained decision log and the
// possessio-waf log, with the telemetry's own parsers (go/telemetry/ingest),
// read-only. No figure is estimated: a log that cannot be read shows as such.
package traffic

import (
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/ingest"
)

// Limits.
const (
	maxRecent = 100
	maxRoutes = 1000
	maxRules  = 1000
	hours     = 24
)

// Counts by decision.
type Counts struct {
	Allow   int `json:"allow"`
	Monitor int `json:"monitor_allow"`
	Deny    int `json:"deny"`
}

func (c *Counts) add(decision string) {
	switch decision {
	case "allow":
		c.Allow++
	case "monitor_allow":
		c.Monitor++
	case "deny":
		c.Deny++
	}
}

// Decision is a recent refusal or monitor finding of the gate.
type Decision struct {
	At       time.Time `json:"at"`
	Route    string    `json:"route"`
	Mode     string    `json:"mode"`
	Decision string    `json:"decision"`
	Reason   string    `json:"reason"`
	Status   int64     `json:"status"`
	Method   string    `json:"method"`
}

// Hour is one hour of decisions.
type Hour struct {
	Start time.Time `json:"start"`
	Counts
}

// GateView is the gate's side.
type GateView struct {
	Configured  bool               `json:"configured"`
	Lines       int                `json:"lines"`
	Bad         int                `json:"bad"`
	ChainBreaks int                `json:"chain_breaks"`
	Total       Counts             `json:"total"`
	Routes      map[string]*Counts `json:"routes"`
	Reasons     map[string]int     `json:"reasons"`
	Hours       []Hour             `json:"hours"`
	Recent      []Decision         `json:"recent"`
	Bundles     []string           `json:"bundles"` // cpsync events seen in the same log
	Last        time.Time          `json:"last"`
	// Contracts per application (BK-CO48): what each contract found and the file the gate says it loaded or refused.
	Contracts  map[string]*Contract `json:"-"`
	GuardFile  *GuardFile           `json:"-"`
	GuardAlarm *GuardFile           `json:"-"` // refusal after the last file loaded; nil when there is none
}

// Contract counts the requests of one application, and the ones that broke its contract, since the gate loaded the
// contract that is in force (or since the start of what this log holds).
type Contract struct {
	Requests                     int
	WouldRefuse, Refused, Failed int
	Findings                     map[Finding]int
}

// Finding is the type of a violation and the declared field, never a value.
type Finding struct{ Type, Field string }

// GuardFile is what the gate wrote when it loaded or refused the contracts file.
type GuardFile struct {
	At       time.Time `json:"at"`
	Sequence int64     `json:"sequence,omitempty"`
	Digest   string    `json:"digest,omitempty"`
	Diff     string    `json:"diff,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}

// Match is a recent WAF match.
type Match struct {
	At          time.Time `json:"at"`
	Rules       string    `json:"rules"`
	Blocking    bool      `json:"blocking"`
	Interrupted bool      `json:"interrupted"`
}

// WAFView is the WAF's side.
type WAFView struct {
	Configured  bool           `json:"configured"`
	Lines       int            `json:"lines"`
	Mode        string         `json:"mode"`
	ModeChanges []string       `json:"mode_changes"`
	Alarms      int            `json:"alarms"`
	Matches     int            `json:"matches"`
	Blocking    int            `json:"blocking"`
	Interrupted int            `json:"interrupted"`
	Rules       map[string]int `json:"rules"`
	Recent      []Match        `json:"recent"`
	Last        time.Time      `json:"last"`
}

// Stats accumulates both views.
type Stats struct {
	mu    sync.Mutex
	gate  GateView
	waf   WAFView
	gp    *ingest.GateLog
	wp    *ingest.WAF
	hours map[int64]*Counts
}

// New returns empty stats; gateOn and wafOn say which logs are configured.
func New(gateOn, wafOn bool) *Stats {
	return &Stats{gate: GateView{Configured: gateOn, Routes: map[string]*Counts{}, Reasons: map[string]int{}, Contracts: map[string]*Contract{}},
		waf: WAFView{Configured: wafOn, Rules: map[string]int{}}, gp: &ingest.GateLog{}, wp: &ingest.WAF{}, hours: map[int64]*Counts{}}
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	if len(s) > 128 {
		s = s[:128]
	}
	return s
}

func num(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	}
	return 0
}

func push[T any](s []T, v T) []T {
	s = append(s, v)
	if len(s) > maxRecent {
		s = append(s[:0:0], s[len(s)-maxRecent:]...)
	}
	return s
}

// GateLine reads one line of the decision log.
func (s *Stats) GateLine(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gate.Lines++
	rs, err := s.gp.Parse(line)
	if err != nil {
		s.gate.Bad++
		return
	}
	for _, r := range rs {
		switch {
		case r.Type == "audit.chain_broken":
			s.gate.ChainBreaks++
		case r.Type == "gate.decision":
			s.decision(r)
		case r.Type == "bundle.sync" && strings.HasPrefix(str(r.Attrs, "event"), "guard-"):
			s.guardFile(r)
		case len(r.Type) > 7 && r.Type[:7] == "bundle.":
			s.gate.Bundles = push(s.gate.Bundles, r.At.UTC().Format(time.RFC3339)+" "+r.Type+" "+r.Reason)
		}
	}
}

func (s *Stats) guardFile(r telemetry.Raw) {
	f := &GuardFile{At: r.At, Sequence: num(r.Attrs, "version"), Digest: str(r.Attrs, "digest"), Diff: str(r.Attrs, "diff")}
	if str(r.Attrs, "event") == "guard-loaded" {
		s.gate.GuardFile, s.gate.GuardAlarm = f, nil
		diff, _ := r.Attrs["diff"].(string)
		for _, l := range strings.Split(diff, "; ") { // a new contract: what the old one found says nothing about it
			if app, what, ok := strings.Cut(l, ": "); ok && (strings.HasPrefix(what, "added") || strings.Contains(what, "contract changed")) {
				delete(s.gate.Contracts, app)
			}
		}
		return
	}
	if str(r.Attrs, "event") == "guard-refused" { // guard-off is no alarm: the console has no folder then and says so
		f.Reason = strings.TrimPrefix(r.Reason, "guard.file_")
		s.gate.GuardAlarm = f
	}
}

func (s *Stats) contract(route string, r telemetry.Raw) {
	c := s.gate.Contracts[route]
	if c == nil {
		if len(s.gate.Contracts) >= maxRoutes {
			return
		}
		c = &Contract{Findings: map[Finding]int{}}
		s.gate.Contracts[route] = c
	}
	c.Requests++
	action := str(r.Attrs, "contract_action")
	if action == "" {
		return
	}
	switch action {
	case "would_deny":
		c.WouldRefuse++
	case "deny":
		c.Refused++
	default:
		c.Failed++
	}
	k := Finding{str(r.Attrs, "contract_type"), str(r.Attrs, "contract_field")}
	if c.Findings[k] > 0 || len(c.Findings) < maxRecent {
		c.Findings[k]++
	}
}

func (s *Stats) decision(r telemetry.Raw) {
	route := str(r.Attrs, "route")
	if route == "" {
		route = "(none)"
	}
	s.gate.Total.add(r.Outcome)
	c := s.gate.Routes[route]
	if c == nil && len(s.gate.Routes) < maxRoutes {
		c = &Counts{}
		s.gate.Routes[route] = c
	}
	if c != nil {
		c.add(r.Outcome)
	}
	s.contract(route, r)
	if r.Outcome != "allow" && len(s.gate.Reasons) < maxRules {
		s.gate.Reasons[r.Reason]++
	}
	if !r.At.IsZero() {
		h := r.At.UTC().Truncate(time.Hour).Unix()
		if s.hours[h] == nil {
			s.hours[h] = &Counts{}
		}
		s.hours[h].add(r.Outcome)
		if r.At.After(s.gate.Last) {
			s.gate.Last = r.At
		}
	}
	if r.Outcome != "allow" {
		s.gate.Recent = push(s.gate.Recent, Decision{At: r.At, Route: route, Mode: str(r.Attrs, "mode"), Decision: r.Outcome, Reason: r.Reason,
			Status: num(r.Attrs, "status"), Method: str(r.Attrs, "method")})
	}
}

// WAFLine reads one line of the possessio-waf log.
func (s *Stats) WAFLine(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waf.Lines++
	if g := modeLine(line); g != "" {
		s.waf.Mode = g
	}
	rs, err := s.wp.Parse(line)
	if err != nil {
		return
	}
	for _, r := range rs {
		if !r.At.IsZero() && r.At.After(s.waf.Last) {
			s.waf.Last = r.At
		}
		switch r.Type {
		case "waf.match":
			s.waf.Matches++
			b, _ := r.Attrs["blocking"].(bool)
			in, _ := r.Attrs["interrupted"].(bool)
			if b {
				s.waf.Blocking++
			}
			if in {
				s.waf.Interrupted++
			}
			rules := str(r.Attrs, "rules")
			if len(s.waf.Rules) < maxRules || s.waf.Rules[rules] > 0 {
				s.waf.Rules[rules]++
			}
			s.waf.Recent = push(s.waf.Recent, Match{At: r.At, Rules: rules, Blocking: b, Interrupted: in})
		case "waf.mode_change":
			s.waf.Mode = str(r.Attrs, "to")
			s.waf.ModeChanges = push(s.waf.ModeChanges, r.At.UTC().Format(time.RFC3339)+" "+str(r.Attrs, "from")+" -> "+str(r.Attrs, "to"))
		case "waf.alarm":
			s.waf.Alarms++
		}
	}
}

// modeLine extracts the mode of a startup line the parser keeps to itself.
func modeLine(line string) string {
	var y, mo, d, h, mi, se int
	var mode, set string
	if n, _ := fmt.Sscanf(line, "%d/%d/%d %d:%d:%d possessio-waf: mode=%s rule_set=%s", &y, &mo, &d, &h, &mi, &se, &mode, &set); n == 8 &&
		(mode == "monitor" || mode == "enforce") {
		return mode
	}
	return ""
}

// Snapshot copies both views; the gate hours are the 24 before now.
func (s *Stats) Snapshot(now time.Time) (GateView, WAFView) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.gate
	g.Routes = map[string]*Counts{}
	for k, v := range s.gate.Routes {
		c := *v
		g.Routes[k] = &c
	}
	g.Reasons = map[string]int{}
	for k, v := range s.gate.Reasons {
		g.Reasons[k] = v
	}
	g.Contracts = map[string]*Contract{}
	for k, v := range s.gate.Contracts {
		c := *v
		c.Findings = maps.Clone(v.Findings)
		g.Contracts[k] = &c
	}
	g.Recent = reverse(s.gate.Recent)
	g.Bundles = append([]string(nil), s.gate.Bundles...)
	end := now.UTC().Truncate(time.Hour)
	for i := hours - 1; i >= 0; i-- {
		st := end.Add(-time.Duration(i) * time.Hour)
		h := Hour{Start: st}
		if c := s.hours[st.Unix()]; c != nil {
			h.Counts = *c
		}
		g.Hours = append(g.Hours, h)
	}
	w := s.waf
	w.Rules = map[string]int{}
	type kv struct {
		k string
		v int
	}
	var top []kv
	for k, v := range s.waf.Rules {
		top = append(top, kv{k, v})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].v > top[j].v || (top[i].v == top[j].v && top[i].k < top[j].k) })
	for i, e := range top {
		if i >= 20 {
			break
		}
		w.Rules[e.k] = e.v
	}
	w.Recent = reverse(s.waf.Recent)
	w.ModeChanges = append([]string(nil), s.waf.ModeChanges...)
	return g, w
}

func reverse[T any](in []T) []T {
	out := make([]T, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

// Follow polls the logs (read-only, across rotation and truncation) until stop closes.
func (s *Stats) Follow(gatePath, wafPath string, every time.Duration, stop <-chan struct{}) {
	var gt, wt *ingest.Tail
	if gatePath != "" {
		gt = ingest.NewTail(gatePath, false)
	}
	if wafPath != "" {
		wt = ingest.NewTail(wafPath, false)
	}
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		if gt != nil {
			for _, l := range gt.Poll() {
				s.GateLine(l)
			}
		}
		if wt != nil {
			for _, l := range wt.Poll() {
				s.WAFLine(l)
			}
		}
		select {
		case <-stop:
			return
		case <-tk.C:
		}
	}
}
