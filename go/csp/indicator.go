// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"sort"
	"strings"
	"time"
)

// Indicator is one item the edge classified as compromised by itself (BK-CP90). It carries no application, route,
// path, page or client: only the script digest or the foreign origin, so the subscribers' central can compare it
// across deployments.
type Indicator struct {
	Kind      string    `json:"kind"`  // script-digest | origin
	Value     string    `json:"value"` // SHA-256 base64 of the script, or scheme://host[:port]
	Directive string    `json:"directive,omitempty"`
	Reason    string    `json:"reason"` // approved-script-changed | denied-script-served | blocked-origin
	Count     int       `json:"count"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
}

// MinOriginReports is how many blocked loads of a foreign origin, on enforced routes, make it an indicator
// (BK-CP90): one report alone may be a browser extension or a single tampered client.
const MinOriginReports = 5

// Detector turns events into indicators. Each indicator is handed out once per process.
type Detector struct {
	m    map[[2]string]*Indicator
	done map[[2]string]bool
}

// NewDetector returns an empty detector.
func NewDetector() *Detector {
	return &Detector{m: map[[2]string]*Indicator{}, done: map[[2]string]bool{}}
}

func (d *Detector) add(kind, value, dir, reason string, n int, t time.Time) {
	k := [2]string{kind, value}
	in := d.m[k]
	if in == nil {
		in = &Indicator{Kind: kind, Value: value, Directive: dir, Reason: reason, First: t}
		d.m[k] = in
	}
	in.Count += n
	if t.After(in.Last) {
		in.Last = t
	}
	if !t.IsZero() && t.Before(in.First) {
		in.First = t
	}
}

// Add feeds one event. Only what an enforced protection refused, or an approved script that changed, counts:
// what report-only reports during learning is mostly legitimate and stays out (BK-CP90).
func (d *Detector) Add(e Event) {
	switch e.Event {
	case "script.changed":
		if e.Digest != "" {
			d.add("script-digest", e.Digest, "", "approved-script-changed", 1, e.Time)
		}
	case "script.denied":
		if e.Digest != "" {
			d.add("script-digest", e.Digest, "", "denied-script-served", 1, e.Time)
		}
	case "csp.violation", "csp.violation.repeat":
		v := e.Violation
		if v == nil || v.Disposition != "enforce" || !(strings.HasPrefix(v.Blocked, "https://") || strings.HasPrefix(v.Blocked, "http://")) {
			return
		}
		dir := strings.TrimSuffix(strings.TrimSuffix(v.Directive, "-elem"), "-attr")
		if dir != "script-src" && dir != "connect-src" && dir != "frame-src" && dir != "form-action" && dir != "default-src" {
			return
		}
		n := e.Count
		if n == 0 {
			n = 1
		}
		d.add("origin", v.Blocked, dir, "blocked-origin", n, e.Time)
	}
}

// Ready returns the indicators that passed their threshold and were not handed out before, oldest first.
func (d *Detector) Ready() []Indicator {
	var out []Indicator
	for k, in := range d.m {
		if d.done[k] || (in.Kind == "origin" && in.Count < MinOriginReports) {
			continue
		}
		d.done[k] = true
		out = append(out, *in)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].First.Equal(out[j].First) {
			return out[i].First.Before(out[j].First)
		}
		return out[i].Value < out[j].Value
	})
	return out
}
