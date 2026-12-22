// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Authors of the versions nobody approved by hand.
const (
	SeedBy = "possessio-csp seed"
	AutoBy = "possessio-csp auto"
)

// Seed puts every application of the edge under observation (BK-CP55): one route "/" that learns, with the
// same-origin baseline reported and never enforced, and no script check. An application whose host the version in
// force already covers is left alone, whatever its policy; nothing is ever removed. It returns the version in force
// and whether a new one was stored.
func (s Store) Seed(apps []App, now time.Time) (int, bool, error) {
	cur, err := s.Current()
	if err != nil {
		h, herr := s.History()
		// Only an empty store is seeded from nothing: a broken one is for the operator to look at (BK-CP53).
		if !errors.Is(err, os.ErrNotExist) || herr != nil || len(h) > 0 {
			return 0, false, err
		}
		cur = &Policy{}
	}
	next := *cur
	next.Apps = append([]App(nil), cur.Apps...)
	covered, ids := map[string]bool{}, map[string]int{}
	for i, a := range next.Apps {
		ids[a.ID] = i
		for _, h := range a.Hosts {
			covered[strings.ToLower(h)] = true
		}
	}
	var added []string
	for _, a := range apps {
		var hosts []string
		for _, h := range a.Hosts {
			if h = strings.ToLower(h); !covered[h] {
				covered[h] = true
				hosts = append(hosts, h)
			}
		}
		if len(hosts) == 0 {
			continue
		}
		added = append(added, a.ID)
		if i, ok := ids[a.ID]; ok { // same application, new address
			next.Apps[i].Hosts = append(append([]string(nil), next.Apps[i].Hosts...), hosts...)
			continue
		}
		ids[a.ID] = len(next.Apps)
		next.Apps = append(next.Apps, App{ID: a.ID, Hosts: hosts, Routes: []Route{{Prefix: "/", ReportOnly: Baseline(),
			Learn: true, Scripts: Scripts{Mode: ScriptOff}}}})
	}
	if len(added) == 0 {
		return cur.Version, false, nil
	}
	raw, err := json.Marshal(&next)
	if err != nil {
		return 0, false, err
	}
	v, err := s.ApproveFrom(cur.Version, raw, SeedBy, "observation only: "+strings.Join(added, ", "), now)
	return v, err == nil, err
}

// AutoHeld reports whether an operator undid an automatic version and approved nothing since (BK-CP86): the automatic
// side then proposes and does not promote, or it would put back in seconds what the operator just took out.
func AutoHeld(h []HistoryEntry) bool {
	by, held := map[int]string{}, false
	for _, e := range h {
		switch e.Action {
		case "approve":
			by[e.Version] = e.By
			if e.By != AutoBy && e.By != SeedBy {
				held = false
			}
		case "rollback":
			held = held || by[e.From] == AutoBy
		}
	}
	return held
}

// ErrMoved is returned by ApproveFrom when another version went into force in the meantime.
var ErrMoved = fmt.Errorf("%w: another version went into force meanwhile", ErrStore)
