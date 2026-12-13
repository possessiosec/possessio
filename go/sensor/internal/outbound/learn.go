// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"net/netip"
	"sort"
	"strconv"
	"time"
)

// Learning parameters (BK-N201, BK-N202, BK-N205).
const (
	CollectPeriod    = 30 * 24 * time.Hour // phase collect, then apply
	LearnedDays      = 3                   // distinct days for "learned"
	EstablishedAge   = 30 * 24 * time.Hour // first seen at least this long ago ...
	EstablishedFresh = 30 * 24 * time.Hour // ... and seen within this window
	StaleAfter       = 90 * 24 * time.Hour // removed (tightening, automatic)
	MaxDests         = 4096
	MaxReview        = 512
	maxExes          = 8
	// DefaultAlarmOpen is how long an integrity alarm keeps the period
	// "not clean" when no operator closes it (BK-N204): the sensor takes no
	// command, so the window is local and conservative.
	DefaultAlarmOpen = 7 * 24 * time.Hour
)

// Phases and states.
const (
	PhaseCollect = "collect"
	PhaseApply   = "apply"

	StateCandidate   = "candidate"   // seen, fewer than 3 distinct days
	StateLearned     = "learned"     // 3 or more distinct days
	StateEstablished = "established" // first seen 30+ days ago, seen in the last 30
	StateBlocked     = "always_blocked"
)

// Dest is what is kept about one destination: never a raw stream (BK-N200).
type Dest struct {
	Addr      string    `json:"addr"`
	Port      uint16    `json:"port"`
	Proto     string    `json:"proto"`
	Class     string    `json:"class"`
	Exes      []string  `json:"exes,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Days      int       `json:"days"`
	LastDay   string    `json:"last_day"`
	Today     int       `json:"today"` // samples on LastDay
	Samples   int64     `json:"samples"`
	// ForeignResolver: a name lookup to something other than the resolvers
	// of this host; always blocked by the fence (§4).
	ForeignResolver bool `json:"foreign_resolver,omitempty"`
}

// State is persisted by the caller between runs.
type State struct {
	Started    time.Time        `json:"started"`
	AlarmUntil time.Time        `json:"alarm_until,omitempty"`
	Dests      map[string]*Dest `json:"dests"`
	Review     map[string]*Dest `json:"review"`
	Dropped    int64            `json:"dropped"`
}

// Learner aggregates samples. It is not safe for concurrent use.
type Learner struct {
	st        State
	metadata  []netip.Prefix
	resolvers map[netip.Addr]bool
	changed   bool
}

// NewLearner restores a state. metadata nil means MetadataDefault.
func NewLearner(st State, metadata []netip.Prefix, resolvers []netip.Addr) *Learner {
	l := &Learner{st: st, metadata: metadata, resolvers: map[netip.Addr]bool{}}
	if l.st.Dests == nil {
		l.st.Dests = map[string]*Dest{}
	}
	if l.st.Review == nil {
		l.st.Review = map[string]*Dest{}
	}
	for _, r := range resolvers {
		l.resolvers[r.Unmap().WithZone("")] = true
	}
	return l
}

// State returns the state to persist (shared, read only for the caller).
func (l *Learner) State() State { return l.st }

// Changed reports, and resets, whether a destination or a day was added
// since the last call: the caller persists then.
func (l *Learner) Changed() bool { c := l.changed; l.changed = false; return c }

// Alarm marks an integrity alarm (web_executable_change, bypass_detected,
// an unexplained restart): until open has passed, samples only go to review.
func (l *Learner) Alarm(now time.Time, open time.Duration) {
	if open <= 0 {
		open = DefaultAlarmOpen
	}
	if u := now.Add(open); u.After(l.st.AlarmUntil) {
		l.st.AlarmUntil = u
		l.changed = true
	}
}

// AlarmOpen says whether the period is not clean (BK-N204).
func (l *Learner) AlarmOpen(now time.Time) bool { return now.Before(l.st.AlarmUntil) }

func key(a netip.Addr, port uint16, proto string) string {
	return proto + "|" + netip.AddrPortFrom(a, port).String()
}

// Observe adds one sample (BK-N200, BK-N204).
func (l *Learner) Observe(obs []Obs, now time.Time) {
	now = now.UTC()
	if l.st.Started.IsZero() {
		l.st.Started = now
		l.changed = true
	}
	day := now.Format("2006-01-02")
	into, max := l.st.Dests, MaxDests
	if l.AlarmOpen(now) {
		into, max = l.st.Review, MaxReview
	}
	for _, o := range obs {
		a := o.Addr.Unmap().WithZone("")
		class := Classify(a, l.metadata)
		if class == ClassLoopback {
			continue
		}
		k := key(a, o.Port, o.Proto)
		d := into[k]
		if d == nil {
			if len(into) >= max {
				l.st.Dropped++
				continue
			}
			d = &Dest{Addr: a.String(), Port: o.Port, Proto: o.Proto, Class: class, FirstSeen: now}
			into[k] = d
			l.changed = true
		}
		if IsDNSPort(o.Port) && !l.resolvers[a] {
			d.ForeignResolver = true
		}
		d.LastSeen = now
		d.Samples++
		if d.LastDay != day {
			d.LastDay, d.Today = day, 0
			d.Days++
			l.changed = true
		}
		d.Today++
		if o.Exe != "" && len(d.Exes) < maxExes && !has(d.Exes, o.Exe) {
			d.Exes = append(d.Exes, o.Exe)
			sort.Strings(d.Exes)
			l.changed = true
		}
	}
	l.prune(now)
}

func has(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// prune removes what was not seen for 90 days: that only tightens (BK-N205).
func (l *Learner) prune(now time.Time) {
	for _, m := range []map[string]*Dest{l.st.Dests, l.st.Review} {
		for k, d := range m {
			if now.Sub(d.LastSeen) > StaleAfter {
				delete(m, k)
				l.changed = true
			}
		}
	}
}

// StateOf a destination now (BK-N202).
func (d *Dest) StateOf(now time.Time) string {
	switch {
	case d.Class == ClassMetadata || d.ForeignResolver:
		return StateBlocked
	case now.Sub(d.FirstSeen) >= EstablishedAge && now.Sub(d.LastSeen) <= EstablishedFresh && d.Days >= LastedDaysFloor:
		return StateEstablished
	case d.Days >= LearnedDays:
		return StateLearned
	}
	return StateCandidate
}

// LastedDaysFloor keeps a destination seen once 31 days ago and once today
// from being "established": it must also be learned (3 distinct days).
const LastedDaysFloor = LearnedDays

// Proposed is one line of the proposal the console shows and an operator
// signs (BK-N205). Internet destinations need a name the operator confirms
// (BK-N203): the sensor never resolves names nor guesses them.
type Proposed struct {
	Dest
	State     string `json:"state"`
	NeedsName bool   `json:"needs_name,omitempty"`
}

// Proposal is the learned set at one moment.
type Proposal struct {
	Phase   string     `json:"phase"`
	Since   time.Time  `json:"since"`
	Dests   []Proposed `json:"dests"`
	Review  []Proposed `json:"review,omitempty"`
	Dropped int64      `json:"dropped,omitempty"`
}

// Proposal returns every destination with its state, the busiest first, and
// the review list of samples taken while an alarm was open.
func (l *Learner) Proposal(now time.Time) Proposal {
	now = now.UTC()
	p := Proposal{Phase: PhaseCollect, Since: l.st.Started, Dropped: l.st.Dropped}
	if !l.st.Started.IsZero() && now.Sub(l.st.Started) >= CollectPeriod {
		p.Phase = PhaseApply
	}
	p.Dests = list(l.st.Dests, now)
	p.Review = list(l.st.Review, now)
	return p
}

func list(m map[string]*Dest, now time.Time) []Proposed {
	out := make([]Proposed, 0, len(m))
	for _, d := range m {
		pr := Proposed{Dest: *d, State: d.StateOf(now)}
		pr.Exes = append([]string(nil), d.Exes...)
		pr.NeedsName = d.Class == ClassInternet && pr.State != StateBlocked
		out = append(out, pr)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Samples != out[j].Samples {
			return out[i].Samples > out[j].Samples
		}
		return out[i].Proto+out[i].Addr+strconv.Itoa(int(out[i].Port)) < out[j].Proto+out[j].Addr+strconv.Itoa(int(out[j].Port))
	})
	return out
}
