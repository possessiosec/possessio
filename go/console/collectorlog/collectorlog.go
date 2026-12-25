// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package collectorlog turns the JSON lines possessio-collector writes (-out)
// into what the console shows of legacy servers: one host per sensor the
// collector accepted from, its last heartbeat, the state of its verified
// chain and recent events (S-0041).
//
// The collector verified signatures and chains; the console only reads its
// conclusions. Strings that came from a sensor stay untrusted (BK-N82): they
// are capped here and rendered as text, never markup, by the interface.
package collectorlog

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/console/learnprofile"
)

// Chain states of a host.
const (
	ChainVerified  = "verified"  // every accepted envelope extended the chain
	ChainGap       = "gap"       // the last anomaly was a gap (the spool may have dropped envelopes)
	ChainRestarted = "restarted" // the sensor started a new chain
)

// Fence states of a port, as the fence reported them (BK-N115..N122).
const (
	FencePlanned         = "planned"          // simulated; the plan waits for a signed apply
	FenceAwaitingConfirm = "awaiting_confirm" // applied; rolls back alone without a signed confirm
	FenceInForce         = "in_force"         // confirmed
	FenceNone            = "none"             // removed, rolled back or cleared
)

// FencePort is the fence state of one application port of a host.
type FencePort struct {
	Port              uint16    `json:"port"`
	State             string    `json:"state"`
	Since             time.Time `json:"since"`
	LastAction        string    `json:"last_action"`
	LastResult        string    `json:"last_result"`
	LastReason        string    `json:"last_reason"`
	LastAt            time.Time `json:"last_at"`
	PlanHash          string    `json:"plan_hash,omitempty"`
	WouldBlock        []string  `json:"would_block,omitempty"`
	AllowedSourceSeen bool      `json:"allowed_source_seen"`
	Refusals          int       `json:"refusals"`
	Drifts            int       `json:"drifts"`
	Rollbacks         int       `json:"rollbacks"`
}

// FencePolicy is the operator keys and quorum a host's fence reported at start.
type FencePolicy struct {
	Host           string        `json:"host"`
	Ports          []uint16      `json:"ports"`
	RequiredApply  int           `json:"required_apply"`
	ConfirmSeconds int           `json:"confirm_seconds"`
	Operators      []OperatorKey `json:"operators"`
	At             time.Time     `json:"at"`
}

// OperatorKey is an operator key id and its SHA-256 fingerprint.
type OperatorKey struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// Flow is an aggregated connection a sensor observed (the console's map).
type Flow struct {
	Dir   string `json:"dir"`
	Local string `json:"local"`
	Peer  string `json:"peer"`
	Port  uint16 `json:"port"`
	Proto string `json:"proto"`
	Count int    `json:"count"`
}

// Host statuses.
const (
	StatusOK     = "ok"
	StatusAlarm  = "alarm"
	StatusSilent = "silent"
)

// Limits.
const (
	MaxEvents     = 300
	MaxHostEvents = 50
	MaxHosts      = 10000
	maxField      = 128
	silenceBeats  = 5 // BK-N64, the same as the collector
	alarmWindow   = 24 * time.Hour
)

// Host is one legacy server as the collector saw it.
type Host struct {
	Sensor        string    `json:"sensor"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	LastSeq       uint64    `json:"last_seq"`
	Accepted      int       `json:"accepted"`

	Version      string `json:"version"`
	Tier         string `json:"tier"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	AnalysisMode string `json:"analysis_mode"`
	Dropped      int64  `json:"dropped"`
	Rejected     int64  `json:"rejected"`
	Pending      int    `json:"pending"`
	Unreadable   int    `json:"unreadable"`
	Errors       int64  `json:"errors"`

	Chain        string    `json:"chain"`
	Gaps         int       `json:"gaps"`
	LastGapSize  uint64    `json:"last_gap_size"`
	LastGapAt    time.Time `json:"last_gap_at"`
	Restarts     int       `json:"restarts"`
	DropAlarms   int       `json:"drop_alarms"`
	Alarms       int       `json:"alarms"`
	LastAlarm    string    `json:"last_alarm"`
	LastAlarmAt  time.Time `json:"last_alarm_at"`
	SilenceAlarm time.Time `json:"silence_alarm"`

	ClaimedRefusals int       `json:"claimed_refusals"`
	LastRefusal     string    `json:"last_refusal"`
	LastRefusalAt   time.Time `json:"last_refusal_at"`

	FenceStarted   time.Time    `json:"fence_started"`
	FencePolicy    *FencePolicy `json:"fence_policy"`
	Flows          []Flow       `json:"flows"`
	FlowsAt        time.Time    `json:"flows_at"`
	LastCommandSeq uint64       `json:"last_command_seq"`
	Fence          []FencePort  `json:"fence"`
	fence          map[uint16]*FencePort

	Containment *Containment `json:"containment,omitempty"`

	Status string  `json:"status"`
	Events []Event `json:"events"`
}

// Event is a line worth showing: an alarm, a sensor event or a refusal.
type Event struct {
	At          time.Time `json:"at"`
	Sensor      string    `json:"sensor"`
	Claimed     bool      `json:"claimed"` // sensor id only claimed by a refused envelope
	Result      string    `json:"result"`
	Kind        string    `json:"kind,omitempty"`
	Seq         uint64    `json:"seq,omitempty"`
	Alarm       string    `json:"alarm,omitempty"`
	Event       string    `json:"event,omitempty"`
	Path        string    `json:"path,omitempty"`
	Indicators  []string  `json:"indicators,omitempty"`
	EvaluatedOn string    `json:"evaluated_on,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Port        uint16    `json:"port,omitempty"`
	Action      string    `json:"action,omitempty"`
	FenceResult string    `json:"fence_result,omitempty"`
	PlanHash    string    `json:"plan_hash,omitempty"`
	WouldBlock  []string  `json:"would_block,omitempty"`
}

// Snapshot is the console's view at a moment.
type Snapshot struct {
	Now                  time.Time `json:"now"`
	HeartbeatInterval    string    `json:"heartbeat_interval"`
	Lines                int       `json:"lines"`
	BadLines             int       `json:"bad_lines"`
	UnattributedRefusals int       `json:"unattributed_refusals"`
	Hosts                []Host    `json:"hosts"`
	Events               []Event   `json:"events"`
}

// Store holds the state built from the lines.
type Store struct {
	learn        *learnprofile.Store // learning mode of the tracers (sensor-learn.md)
	mu           sync.Mutex
	hosts        map[string]*Host
	events       []Event // ring, oldest first
	lines, bad   int
	unattributed int
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{hosts: map[string]*Host{}, learn: learnprofile.NewStore()} }

// Learn is what the tracers reported in learning mode (S-0051).
func (s *Store) Learn() *learnprofile.Store { return s.learn }

var sensorRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type line struct {
	Result        string          `json:"result"`
	Sensor        string          `json:"sensor"`
	ClaimedSensor string          `json:"claimed_sensor"`
	Seq           uint64          `json:"seq"`
	Kind          string          `json:"kind"`
	Alarm         json.RawMessage `json:"alarm"`
	Event         string          `json:"event"`
	Path          string          `json:"path"`
	Indicators    []string        `json:"indicators"`
	EvaluatedOn   string          `json:"evaluated_on"`
	Reason        string          `json:"reason"`
	Port          uint16          `json:"port"`
	FenceResult   string          `json:"fence_result"`
	Action        string          `json:"action"`
	CommandSeq    uint64          `json:"command_seq"`
	PlanHash      string          `json:"plan_hash"`
	WouldBlock    blockedNames    `json:"would_block"`
	AllowedSeen   bool            `json:"allowed_source_seen"`
	Policy        *FencePolicy    `json:"policy"`
	Flows         []Flow          `json:"flows"`
	Learn         json.RawMessage `json:"learn"`
	containLine
	At   string `json:"at"`
	Host *struct {
		Version      string `json:"version"`
		Tier         string `json:"tier"`
		OS           string `json:"os"`
		Arch         string `json:"arch"`
		AnalysisMode string `json:"analysis_mode"`
		Dropped      int64  `json:"dropped"`
		Rejected     int64  `json:"rejected"`
		Pending      int    `json:"pending"`
		Unreadable   int    `json:"unreadable"`
		Errors       int64  `json:"errors"`
	} `json:"host"`
}

func capped(s string) string {
	if len(s) > maxField {
		return s[:maxField]
	}
	return s
}

func cappedList(in []string) []string {
	if len(in) > 16 {
		in = in[:16]
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = capped(s)
	}
	return out
}

// alarmName reads "alarm": a string, or absent.
func alarmName(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return capped(s), true
}

// Apply reads one line. Lines it cannot read are counted, never guessed.
func (s *Store) Apply(raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines++
	var l line
	if len(raw) > 64<<10 || json.Unmarshal(raw, &l) != nil {
		s.bad++
		return
	}
	at, err := time.Parse(time.RFC3339, l.At)
	alarm, okAlarm := alarmName(l.Alarm)
	if err != nil || !okAlarm {
		s.bad++
		return
	}
	switch l.Result {
	case "accepted":
		if !sensorRe.MatchString(l.Sensor) || l.Seq == 0 || l.Kind == "" {
			s.bad++
			return
		}
		s.accepted(l, alarm, at)
	case "refused":
		s.refused(l, at)
	case "alarm":
		if !sensorRe.MatchString(l.Sensor) || alarm == "" {
			s.bad++
			return
		}
		ev := Event{At: at, Sensor: l.Sensor, Result: "alarm", Alarm: alarm}
		if h := s.hosts[l.Sensor]; h != nil {
			h.Alarms++
			h.LastAlarm, h.LastAlarmAt = alarm, at
			if alarm == "silence" {
				h.SilenceAlarm = at
			}
			s.push(h, ev)
		} else {
			s.push(nil, ev)
		}
	default:
		s.bad++
	}
}

func (s *Store) accepted(l line, alarm string, at time.Time) {
	h := s.hosts[l.Sensor]
	if h == nil {
		if len(s.hosts) >= MaxHosts {
			s.bad++
			return
		}
		h = &Host{Sensor: l.Sensor, FirstSeen: at, Chain: ChainVerified}
		s.hosts[l.Sensor] = h
	}
	prev := h.LastSeq
	h.LastSeen, h.LastSeq = at, l.Seq
	h.Accepted++
	switch alarm {
	case "gap":
		h.Chain, h.Gaps, h.LastGapAt = ChainGap, h.Gaps+1, at
		if prev > 0 && l.Seq > prev+1 {
			h.LastGapSize = l.Seq - prev - 1
		}
	case "restart":
		h.Chain, h.Restarts = ChainRestarted, h.Restarts+1
	case "dropped":
		h.DropAlarms++
	}
	if l.Kind == "heartbeat" {
		h.LastHeartbeat = at
		if m := l.Host; m != nil {
			h.Version, h.Tier, h.OS, h.Arch, h.AnalysisMode = capped(m.Version), capped(m.Tier), capped(m.OS), capped(m.Arch), capped(m.AnalysisMode)
			h.Dropped, h.Rejected, h.Pending, h.Unreadable, h.Errors = m.Dropped, m.Rejected, m.Pending, m.Unreadable, m.Errors
		}
	}
	if alarm != "" {
		h.Alarms++
		h.LastAlarm, h.LastAlarmAt = alarm, at
	}
	if l.Kind == "event" && l.Event == "flows" { // the latest snapshot replaces the previous; not an event
		h.Flows, h.FlowsAt = nil, at
		for i, f := range l.Flows {
			if i >= 256 {
				break
			}
			h.Flows = append(h.Flows, Flow{Dir: capped(f.Dir), Local: capped(f.Local), Peer: capped(f.Peer), Port: f.Port, Proto: capped(f.Proto), Count: f.Count})
		}
		return
	}
	if l.Kind == "event" && strings.HasPrefix(l.Event, "learn_") { // BK-AP24: sets and states go to the profile screen
		s.learn.Apply(l.Sensor, l.Event, l.Seq, alarm == "restart", l.Learn, at)
		if alarm == "" {
			return // observations are not events of the overview; alerts and enforce results are
		}
	}
	if l.Kind == "event" {
		fence(h, l, at)
		contain(h, l, at)
	}
	if alarm != "" || l.Kind == "event" {
		s.push(h, Event{At: at, Sensor: l.Sensor, Result: "accepted", Kind: capped(l.Kind), Seq: l.Seq, Alarm: alarm,
			Event: capped(l.Event), Path: capped(l.Path), Indicators: cappedList(l.Indicators), EvaluatedOn: capped(l.EvaluatedOn),
			Reason: capped(l.Reason), Port: l.Port, Action: capped(l.Action), FenceResult: capped(l.FenceResult),
			PlanHash: capped(l.PlanHash), WouldBlock: cappedList(l.WouldBlock)})
	}
}

func (s *Store) refused(l line, at time.Time) {
	ev := Event{At: at, Result: "refused", Reason: capped(l.Reason), Claimed: true}
	h := s.hosts[l.ClaimedSensor]
	if l.ClaimedSensor == "" || h == nil {
		s.unattributed++
		ev.Sensor = capped(l.ClaimedSensor)
		s.push(nil, ev)
		return
	}
	h.ClaimedRefusals++
	h.LastRefusal, h.LastRefusalAt = ev.Reason, at
	ev.Sensor = h.Sensor
	s.push(h, ev)
}

func (s *Store) push(h *Host, ev Event) {
	s.events = append(s.events, ev)
	if len(s.events) > MaxEvents {
		s.events = append(s.events[:0:0], s.events[len(s.events)-MaxEvents:]...)
	}
	if h != nil {
		h.Events = append(h.Events, ev)
		if len(h.Events) > MaxHostEvents {
			h.Events = append(h.Events[:0:0], h.Events[len(h.Events)-MaxHostEvents:]...)
		}
	}
}

func newestFirst(in []Event) []Event {
	out := make([]Event, len(in))
	for i, e := range in {
		out[len(in)-1-i] = e
	}
	return out
}

// Snapshot copies the state; interval is the sensors' heartbeat interval.
func (s *Store) Snapshot(now time.Time, interval time.Duration) Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Snapshot{Now: now, HeartbeatInterval: interval.String(), Lines: s.lines, BadLines: s.bad,
		UnattributedRefusals: s.unattributed, Events: newestFirst(s.events), Hosts: make([]Host, 0, len(s.hosts))}
	for _, h := range s.hosts {
		c := *h
		c.Events = newestFirst(h.Events)
		c.Fence = make([]FencePort, 0, len(h.fence))
		for _, f := range h.fence {
			fp := *f
			fp.WouldBlock = append([]string(nil), f.WouldBlock...)
			c.Fence = append(c.Fence, fp)
		}
		sort.Slice(c.Fence, func(i, j int) bool { return c.Fence[i].Port < c.Fence[j].Port })
		c.fence = nil
		c.Containment = h.Containment.view()
		c.Flows = append([]Flow(nil), h.Flows...)
		if h.FencePolicy != nil {
			fp := *h.FencePolicy
			fp.Ports = append([]uint16(nil), fp.Ports...)
			fp.Operators = append([]OperatorKey(nil), fp.Operators...)
			c.FencePolicy = &fp
		}
		switch {
		case c.LastHeartbeat.IsZero() || now.Sub(c.LastHeartbeat) > silenceBeats*interval:
			c.Status = StatusSilent // silence proves nothing about integrity
		case c.SilenceAlarm.After(c.LastHeartbeat):
			c.Status = StatusSilent
		case recent(now, c.LastAlarmAt) || recent(now, c.LastRefusalAt):
			c.Status = StatusAlarm
		default:
			c.Status = StatusOK
		}
		out.Hosts = append(out.Hosts, c)
	}
	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Sensor < out.Hosts[j].Sensor })
	return out
}

// recent says an alarm still colours the host: the last 24 hours.
func recent(now, t time.Time) bool { return !t.IsZero() && now.Sub(t) < alarmWindow }

const maxFencePorts = 16

// fence applies a fence report to the host's port state.
func fence(h *Host, l line, at time.Time) {
	switch l.Event {
	case "start", "fence_command", "rolled_back", "cleared", "drift_reapplied":
	case "policy":
		if p := l.Policy; p != nil {
			c := FencePolicy{Host: capped(p.Host), RequiredApply: p.RequiredApply, ConfirmSeconds: p.ConfirmSeconds, At: at}
			if len(p.Ports) <= maxFencePorts {
				c.Ports = append([]uint16(nil), p.Ports...)
			}
			for i, o := range p.Operators {
				if i >= 32 {
					break
				}
				c.Operators = append(c.Operators, OperatorKey{ID: capped(o.ID), SHA256: capped(o.SHA256)})
			}
			h.FencePolicy = &c
		}
		return
	default:
		return
	}
	if l.Event == "start" {
		h.FenceStarted = at
	}
	if l.CommandSeq > h.LastCommandSeq {
		h.LastCommandSeq = l.CommandSeq
	}
	if l.Port == 0 {
		return
	}
	if h.fence == nil {
		h.fence = map[uint16]*FencePort{}
	}
	f := h.fence[l.Port]
	if f == nil {
		if len(h.fence) >= maxFencePorts {
			return
		}
		f = &FencePort{Port: l.Port, State: FenceNone, Since: at}
		h.fence[l.Port] = f
	}
	set := func(s string) {
		if f.State != s {
			f.State, f.Since = s, at
		}
	}
	f.LastAt, f.LastReason = at, capped(l.Reason)
	switch l.Event {
	case "fence_command":
		f.LastAction, f.LastResult = capped(l.Action), capped(l.FenceResult)
		if l.FenceResult != "ok" {
			f.Refusals++
			return
		}
		switch l.Action {
		case "simulate":
			set(FencePlanned)
			f.PlanHash, f.WouldBlock, f.AllowedSourceSeen = capped(l.PlanHash), cappedList(l.WouldBlock), l.AllowedSeen
		case "apply":
			set(FenceAwaitingConfirm)
		case "confirm":
			set(FenceInForce)
		case "remove":
			set(FenceNone)
		}
	case "rolled_back":
		f.LastAction, f.LastResult = "rolled_back", "ok"
		f.Rollbacks++
		set(FenceNone)
	case "cleared":
		f.LastAction, f.LastResult = "cleared", "ok"
		set(FenceNone)
	case "drift_reapplied":
		f.LastAction, f.LastResult = "drift_reapplied", "ok"
		f.Drifts++
		set(FenceInForce)
	}
}
