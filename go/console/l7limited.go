// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Requests the edge refused with 429 (BK-L7-66): the traffic limits act in
// every mode, so the screen shows whether they did. The numbers come from the
// edge's own access line (no path, no header) in the copy of the containers'
// output the console already reads for the support package. That copy is made
// every 5 minutes and is short: the window it covers is part of the answer.

const (
	l7SpoolFile   = "envoy.log" // support-spool.sh names the copy after the possessio.component label
	l7SpoolMax    = 8 << 20
	l7MaxSources  = 5
	l7MaxDistinct = 10000
)

type l7Source struct {
	Address string `json:"address"`
	Count   int    `json:"count"`
}

type l7Limited struct {
	Requests int        `json:"requests"` // lines of the window
	Limited  int        `json:"limited"`  // 429 by a token bucket
	Sources  int        `json:"sources"`  // distinct addresses limited
	Top      []l7Source `json:"top"`
	// TopHidden says there were addresses, left out for an operator who is not an admin.
	TopHidden bool       `json:"top_hidden,omitempty"`
	From      time.Time  `json:"from"`
	To        time.Time  `json:"to"`
	Last      *time.Time `json:"last,omitempty"`
}

// readL7Limited returns nil when there is no copy to read.
func readL7Limited(spool string) *l7Limited {
	if spool == "" {
		return nil
	}
	raw, err := readCapped(filepath.Join(spool, l7SpoolFile), l7SpoolMax)
	if err != nil {
		return nil
	}
	out := &l7Limited{Top: []l7Source{}}
	by := map[string]int{}
	for _, l := range strings.Split(string(raw), "\n") {
		ts, rest, ok := strings.Cut(l, " ")
		if !ok || !strings.HasPrefix(rest, "{") {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		var e struct {
			Code   int    `json:"code"`
			Flags  string `json:"flags"`
			Source string `json:"source"`
		}
		if json.Unmarshal([]byte(rest), &e) != nil || e.Code == 0 {
			continue
		}
		out.Requests++
		if out.From.IsZero() || at.Before(out.From) {
			out.From = at
		}
		if at.After(out.To) {
			out.To = at
		}
		// RL is Envoy's own limit; a 429 of the application has no such flag.
		if e.Code != 429 || !hasFlag(e.Flags, "RL") {
			continue
		}
		out.Limited++
		if out.Last == nil || at.After(*out.Last) {
			t := at
			out.Last = &t
		}
		if _, seen := by[e.Source]; seen || len(by) < l7MaxDistinct {
			by[e.Source]++
		}
	}
	out.Sources = len(by)
	for a, n := range by {
		out.Top = append(out.Top, l7Source{a, n})
	}
	sort.Slice(out.Top, func(i, j int) bool {
		if out.Top[i].Count != out.Top[j].Count {
			return out.Top[i].Count > out.Top[j].Count
		}
		return out.Top[i].Address < out.Top[j].Address
	})
	if len(out.Top) > l7MaxSources {
		out.Top = out.Top[:l7MaxSources]
	}
	return out
}

func hasFlag(flags, want string) bool {
	for _, f := range strings.Split(flags, ",") {
		if f == want {
			return true
		}
	}
	return false
}
