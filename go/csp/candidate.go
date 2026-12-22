// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"sort"
	"strings"
	"time"
)

// Source is one source of a candidate policy with where it came from, so the operator approves each one knowing
// why it is there (BK-CP42).
type Source struct {
	Directive string    `json:"directive"`
	Value     string    `json:"value"`
	From      string    `json:"from"` // page | report | default
	Count     int       `json:"count"`
	First     time.Time `json:"first,omitempty"`
}

// Candidate is the proposed policy of one route. It is a proposal: nothing here is applied until an operator
// approves it as a new version (BK-CP43).
type Candidate struct {
	App      string              `json:"app"`
	Route    string              `json:"route"`
	Policy   string              `json:"policy"`
	Sources  []Source            `json:"sources"`
	Notes    []string            `json:"notes,omitempty"`
	Scripts  map[string][]string `json:"scripts,omitempty"`  // path -> digest seen, one per path
	Conflict map[string][]string `json:"conflict,omitempty"` // path -> several digests seen while learning
	// Start is the first event of the route in the logs read; LastChange the first sighting of the newest source
	// or script digest; Ready that enough distinct clients loaded its pages (BK-CP81).
	Start      time.Time `json:"start,omitempty"`
	LastChange time.Time `json:"lastChange,omitempty"`
	Ready      bool      `json:"ready,omitempty"`
	// Blockers are what enforcing this candidate would break; automatic promotion outside an attack waits for an
	// operator while there is one (BK-CP82).
	Blockers []string `json:"blockers,omitempty"`
	// Held are sources and digests first seen after the cutoff of an attack promotion, left out of it (BK-CP83).
	Held []string `json:"held,omitempty"`
}

type key struct{ app, route string }

type acc struct {
	src      map[[2]string]*Source
	notes    map[string]bool
	blockers map[string]bool
	digests  map[string]map[string]time.Time // path -> digest -> first seen
	start    time.Time
	ready    bool
}

// Learner builds candidates from the events of the log.
type Learner struct{ routes map[key]*acc }

func NewLearner() *Learner { return &Learner{routes: map[key]*acc{}} }

func (l *Learner) get(app, route string) *acc {
	k := key{app, route}
	a := l.routes[k]
	if a == nil {
		a = &acc{src: map[[2]string]*Source{}, notes: map[string]bool{}, blockers: map[string]bool{},
			digests: map[string]map[string]time.Time{}}
		l.routes[k] = a
	}
	return a
}

func (a *acc) add(dir, val, from string, n int, t time.Time) {
	k := [2]string{dir, val}
	s := a.src[k]
	if s == nil {
		s = &Source{Directive: dir, Value: val, From: from, First: t}
		a.src[k] = s
	}
	s.Count += n
	if !t.IsZero() && (s.First.IsZero() || t.Before(s.First)) {
		s.First = t
	}
}

func foreign(v string) bool {
	return strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "wss://") || strings.HasPrefix(v, "ws://")
}

// Add feeds one event.
func (l *Learner) Add(e Event) {
	if e.App == "" {
		return
	}
	if e.Route != "" && !e.Time.IsZero() {
		if a := l.get(e.App, e.Route); a.start.IsZero() || e.Time.Before(a.start) {
			a.start = e.Time
		}
	}
	switch e.Event {
	case "csp.route.clients":
		l.get(e.App, e.Route).ready = true
	case "csp.inventory":
		a := l.get(e.App, e.Route)
		for _, it := range e.Items {
			l.item(a, it, e.Time)
		}
	case "script.seen": // only what passed the distinct-client threshold (BK-CP46)
		if e.Path != "" && e.Digest != "" {
			a := l.get(e.App, e.Route)
			if a.digests[e.Path] == nil {
				a.digests[e.Path] = map[string]time.Time{}
			}
			if f, ok := a.digests[e.Path][e.Digest]; !ok || e.Time.Before(f) {
				a.digests[e.Path][e.Digest] = e.Time
			}
		}
	case "csp.violation", "csp.violation.repeat":
		if e.Violation == nil {
			return
		}
		a := l.get(e.App, e.Route)
		n := e.Count
		if n == 0 {
			n = 1
		}
		v := e.Violation
		dir := strings.TrimSuffix(strings.TrimSuffix(v.Directive, "-elem"), "-attr")
		switch {
		case foreign(v.Blocked):
			a.add(dir, v.Blocked, "report", n, e.Time)
		case v.Blocked == "data:" && (dir == "img-src" || dir == "font-src"):
			a.add(dir, "data:", "report", n, e.Time)
		case v.Blocked == "inline" || v.Blocked == "eval":
			a.notes[dir+": the browser reported "+v.Blocked+" code on "+v.Document+"; it is never proposed (BK-CP44)"] = true
			if v.Blocked == "eval" && dir == "script-src" {
				a.blockers["code run by eval"] = true
			}
		}
	}
}

func (l *Learner) item(a *acc, it Item, t time.Time) {
	switch it.Kind {
	case KindScriptSrc, KindStyleSrc, KindImgSrc, KindFrameSrc, KindFormAction:
		dir := it.Kind
		if foreign(it.Value) {
			a.add(dir, it.Value, "page", 1, t)
		} else if it.Value == "data:" && dir == KindImgSrc {
			a.add(dir, "data:", "page", 1, t)
		} else if it.Value != "" && !strings.HasPrefix(it.Value, "/") && it.Value != "invalid" {
			a.notes[dir+": source "+it.Value+" seen in a page; not proposed, review by hand"] = true
		}
	case KindScriptInline:
		a.add("script-src", it.Value, "page", 1, t)
	case KindStyleInline:
		a.add("style-src", it.Value, "page", 1, t)
	case KindStyleAttr:
		a.notes["style-src: pages use style attributes; they stop working unless style-src keeps 'unsafe-inline' (lower risk than for scripts; the operator decides)"] = true
	case KindHandler:
		a.notes["script-src: pages use inline event handlers ("+it.Value+"); they need 'unsafe-hashes' and are never proposed: enforcing the policy breaks them (BK-CP44)"] = true
		a.blockers["inline event handlers ("+it.Value+")"] = true
	case KindJSURL:
		a.notes["script-src: pages use javascript: links ("+it.Value+"); never proposed, enforcing the policy breaks them"] = true
		a.blockers["javascript: links"] = true
	case KindObject:
		a.notes["object-src: pages use <"+it.Value+">; the candidate keeps object-src 'none'"] = true
	case KindBase:
		if foreign(it.Value) {
			a.add("base-uri", it.Value, "page", 1, t)
		}
	case KindMetaCSP:
		a.notes["the page declares its own policy in a <meta>; both apply, the stricter wins for each load"] = true
	case KindTruncated:
		a.notes["a page passed the size limit; the inventory of that page is partial"] = true
	}
}

var order = []string{"default-src", "script-src", "style-src", "img-src", "font-src", "connect-src", "frame-src",
	"worker-src", "media-src", "form-action", "base-uri", "object-src", "frame-ancestors"}

var baseline = map[string]string{
	"default-src": "'self'", "script-src": "'self'", "style-src": "'self'", "img-src": "'self'", "font-src": "'self'",
	"connect-src": "'self'", "frame-src": "'self'", "worker-src": "'self'", "media-src": "'self'",
	"form-action": "'self'", "base-uri": "'self'", "object-src": "'none'", "frame-ancestors": "'self'",
}

// Candidates returns one candidate per route seen, ordered by app and route. Only sources actually observed are
// added to the baseline; 'unsafe-inline', 'unsafe-eval', 'unsafe-hashes' and wildcards are never proposed
// (BK-CP44). A script path seen with more than one digest while learning goes to Conflict, not to Scripts: a
// compromised backend could have been serving a changed script during the learning window (BK-CP45).
func (l *Learner) Candidates() []Candidate { return l.CandidatesAt(time.Time{}) }

// CandidatesAt is Candidates with only what was first seen before cutoff; later sources and digests go to Held
// (BK-CP83). A zero cutoff keeps everything.
func (l *Learner) CandidatesAt(cutoff time.Time) []Candidate {
	late := func(t time.Time) bool { return !cutoff.IsZero() && !t.Before(cutoff) }
	var keys []key
	for k := range l.routes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].app != keys[j].app {
			return keys[i].app < keys[j].app
		}
		return keys[i].route < keys[j].route
	})
	var out []Candidate
	for _, k := range keys {
		a := l.routes[k]
		c := Candidate{App: k.app, Route: k.route, Start: a.start, Ready: a.ready}
		byDir := map[string][]string{}
		for _, s := range a.src {
			if !baselineKnown(s.Directive) {
				continue
			}
			if late(s.First) {
				c.Held = append(c.Held, s.Directive+" "+s.Value)
				continue
			}
			c.Sources = append(c.Sources, *s)
			if s.First.After(c.LastChange) {
				c.LastChange = s.First
			}
		}
		sort.Slice(c.Sources, func(i, j int) bool {
			if c.Sources[i].Directive != c.Sources[j].Directive {
				return c.Sources[i].Directive < c.Sources[j].Directive
			}
			return c.Sources[i].Value < c.Sources[j].Value
		})
		for _, s := range c.Sources {
			byDir[s.Directive] = append(byDir[s.Directive], s.Value)
		}
		c.Policy = policyOf(byDir)
		for n := range a.notes {
			c.Notes = append(c.Notes, n)
		}
		sort.Strings(c.Notes)
		for b := range a.blockers {
			c.Blockers = append(c.Blockers, b)
		}
		sort.Strings(c.Blockers)
		for p, ds := range a.digests {
			var list []string
			for d, first := range ds {
				if late(first) {
					c.Held = append(c.Held, "script "+p+" "+d)
					continue
				}
				list = append(list, d)
				if first.After(c.LastChange) {
					c.LastChange = first
				}
			}
			if len(list) == 0 {
				continue
			}
			sort.Strings(list)
			if len(list) == 1 {
				if c.Scripts == nil {
					c.Scripts = map[string][]string{}
				}
				c.Scripts[p] = list
			} else {
				if c.Conflict == nil {
					c.Conflict = map[string][]string{}
				}
				c.Conflict[p] = list
			}
		}
		if len(c.Conflict) > 0 {
			c.Blockers = append(c.Blockers, "scripts seen with more than one version")
		}
		sort.Strings(c.Held)
		out = append(out, c)
	}
	return out
}

// policyOf is the baseline with the observed sources added per directive.
func policyOf(byDir map[string][]string) string {
	var parts []string
	for _, d := range order {
		if d == "object-src" {
			parts = append(parts, "object-src 'none'")
			continue
		}
		parts = append(parts, strings.Join(append([]string{d, baseline[d]}, byDir[d]...), " "))
	}
	return strings.Join(parts, "; ")
}

// Baseline is the candidate of a route where nothing was learned: same origin only, no plugins.
func Baseline() string { return policyOf(nil) }

func baselineKnown(d string) bool { _, ok := baseline[d]; return ok }
