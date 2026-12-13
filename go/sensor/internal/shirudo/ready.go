// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package shirudo

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Promotion rules (BK-SL20..BK-SL24), those of the learned profile
// (sensor-profile.md BK-N173, BK-N174, BK-N184, BK-N186): observation runs at
// least 35 days, every declared rare routine is seen running, and the last
// 14 days have no would-be refusal and no new item. Earlier block is only the
// operator's, on the server, with a recorded reason.
const (
	MinWindow = 35 * 24 * time.Hour
	MinQuiet  = 14 * 24 * time.Hour
)

// Readiness is the state the decision reads.
type Readiness struct {
	ObserveSince   time.Time // first time the observation policies were in force with this release
	LastWouldBlock time.Time // zero: none since ObserveSince
	LastNew        time.Time // zero: no item added since ObserveSince
	Routines       []Routine
	Now            time.Time
}

// Missing lists what still holds block back; empty means ready.
func (r Readiness) Missing() []string {
	var out []string
	if r.ObserveSince.IsZero() {
		return []string{"observation never started"}
	}
	if w := r.Now.Sub(r.ObserveSince); w < MinWindow {
		out = append(out, fmt.Sprintf("window: %d of 35 days", int(w.Hours()/24)))
	}
	for _, rt := range r.Routines {
		if !rt.Seen {
			out = append(out, "routine not seen running: "+rt.Name)
		}
	}
	quietFrom := r.ObserveSince
	for _, t := range []time.Time{r.LastWouldBlock, r.LastNew} {
		if t.After(quietFrom) {
			quietFrom = t
		}
	}
	if q := r.Now.Sub(quietFrom); q < MinQuiet {
		out = append(out, fmt.Sprintf("quiet: %d of 14 days without a would-be refusal or a new item", int(q.Hours()/24)))
	}
	return out
}

// CanBlock decides a promotion. early with a non-empty reason passes before
// readiness; the caller records it (BK-SL23).
func CanBlock(r Readiness, early bool, reason string) error {
	// Early skips the waiting, never the observation itself: without a
	// recorded start of observation there is no profile worth enforcing.
	if r.ObserveSince.IsZero() {
		return errors.New("not ready for block: observation never started (apply --mode observe first); --early does not skip it")
	}
	miss := r.Missing()
	if len(miss) == 0 {
		return nil
	}
	if early {
		if strings.TrimSpace(reason) == "" {
			return errors.New("block before readiness needs --reason")
		}
		return nil
	}
	return errors.New("not ready for block: " + strings.Join(miss, "; ") + " (or --early --reason on the server)")
}
