// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package heal

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"

	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/signed"
	"possessio/sensor/internal/strictjson"
)

// Actions of a heal command.
const (
	ActionRelease  = "release"  // a release notice: install a new good list (BK-N222)
	ActionSimulate = "simulate" // the difference before freezing (BK-N231, BK-N232)
	ActionFreeze   = "freeze"   // "freeze now" (BK-N230, BK-N232)
	ActionThaw     = "thaw"     // two signatures (BK-N240)

	Capability = "heal"
)

// Accepted is a path the operator marks legitimate for one freeze (BK-N231).
type Accepted struct {
	Root   string `json:"root"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Command is the signed body of a heal order. Cap must be "heal", so a
// fence command can never be taken for one and the other way round.
type Command struct {
	V          int        `json:"v"`
	Cap        string     `json:"cap"`
	ID         string     `json:"id"`
	Host       string     `json:"host"`
	Seq        uint64     `json:"seq"`
	IssuedAt   string     `json:"issued_at"`
	ExpiresAt  string     `json:"expires_at"`
	Action     string     `json:"action"`
	Posture    string     `json:"posture,omitempty"`
	ListSHA256 string     `json:"list_sha256,omitempty"`
	Source     string     `json:"source,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	PlanHash   string     `json:"plan_hash,omitempty"`
	Accept     []Accepted `json:"accept,omitempty"`
}

// Results, events and reasons reported upstream (BK-N251).
const (
	ResultOK      = "ok"
	ResultRefused = "refused"

	EventCommand   = "heal_command"
	EventCycle     = "heal_cycle"
	EventLocalThaw = "heal_local_thaw"
	EventStart     = "heal_start"
	EventQuota     = "heal_quarantine_quota"

	ReasonMalformed    = "malformed"
	ReasonBadSignature = "bad_signature"
	ReasonExpired      = "expired"
	ReasonNotYetValid  = "not_yet_valid"
	ReasonTooLong      = "validity_too_long"
	ReasonOtherHost    = "other_host"
	ReasonReplay       = "replay"
	ReasonSignatures   = "not_enough_signatures"
	ReasonNotParanoia  = "not_in_paranoia"
	ReasonNoList       = "no_good_list"
	ReasonOtherList    = "not_the_current_list"
	ReasonListFetch    = "list_unavailable"
	ReasonListInvalid  = "list_invalid"
	ReasonNoPlan       = "no_matching_simulation"
	ReasonNotFrozen    = "not_frozen"
	ReasonAccept       = "accepted_path_changed"
	ReasonScan         = "scan_failed"
	ReasonBreakGlass   = "local_thaw"
)

// Limits (BK-N112 applied to heal).
const (
	MaxValidity    = 15 * time.Minute
	ClockSkew      = 2 * time.Minute
	PlanMaxAge     = 30 * time.Minute
	maxSeenIDs     = 4096
	maxSimulations = 16
	maxAccept      = 256
	maxReason      = 256
)

// Policy is the local, root-owned configuration (BK-N113, BK-N230, BK-N240).
type Policy struct {
	Host           string
	Operators      map[string]ed25519.PublicKey
	RequiredFreeze int // default 1 (BK-N230: two as a local option)
	RequiredThaw   int // at least 2 (BK-N240)
}

// State survives restarts.
type State struct {
	LastSeq     uint64               `json:"last_seq"`
	Seen        map[string]time.Time `json:"seen,omitempty"`
	ListSHA256  string               `json:"list_sha256,omitempty"`
	Frozen      bool                 `json:"frozen"`
	FrozenAt    time.Time            `json:"frozen_at,omitempty"`
	FrozenList  string               `json:"frozen_list,omitempty"`
	FrozenBy    []string             `json:"frozen_by,omitempty"`
	FreezeID    string               `json:"freeze_id,omitempty"`
	Accepted    map[string][]Entry   `json:"accepted,omitempty"`
	Quarantined int64                `json:"quarantined"`
	Restored    int64                `json:"restored"`
}

// Plan is what a simulation shows before the freeze (BK-N231, BK-N232).
type Plan struct {
	ListSHA256 string     `json:"list_sha256"`
	Diffs      []Diff     `json:"diffs"`
	Accepted   []Accepted `json:"accepted,omitempty"`
}

// Report is one auditable step (BK-N251).
type Report struct {
	Event      string   `json:"event"`
	Result     string   `json:"result"`
	Reason     string   `json:"reason,omitempty"`
	CommandID  string   `json:"command_id,omitempty"`
	Seq        uint64   `json:"seq,omitempty"`
	Action     string   `json:"action,omitempty"`
	Signers    []string `json:"signers,omitempty"`
	Why        string   `json:"why,omitempty"` // the operator's reason
	PlanHash   string   `json:"plan_hash,omitempty"`
	Plan       *Plan    `json:"plan,omitempty"`
	ListSHA256 string   `json:"list_sha256,omitempty"`
	Copied     int      `json:"copied,omitempty"`
	Mismatched []string `json:"mismatched,omitempty"`
	Frozen     bool     `json:"frozen"`
	Events     []Event  `json:"events,omitempty"`
}

// Lists keeps the good lists by hash, as their exact signed bytes.
type Lists interface {
	// Fetch brings the list with that hash from the collector.
	Fetch(sha string) ([]byte, error)
	Load(sha string) ([]byte, error)
	Save(sha string, b []byte) error
}

type simulation struct {
	key string
	at  time.Time
}

// Controller executes heal commands. It is not safe for concurrent use.
type Controller struct {
	pol    Policy
	eng    *Engine
	lists  Lists
	st     State
	sims   map[string]simulation
	cached map[string]List
}

// New checks the local policy (two operator keys at least: thawing takes
// two signatures) and restores state.
func New(pol Policy, eng *Engine, lists Lists, st State) (*Controller, error) {
	if pol.Host == "" || eng == nil || lists == nil {
		return nil, errors.New("heal: host, engine and lists are required")
	}
	if len(pol.Operators) < 2 {
		return nil, errors.New("heal: at least two operator keys: thawing takes two signatures (BK-N240)")
	}
	for id, pub := range pol.Operators {
		if id == "" || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("heal: bad operator key")
		}
	}
	if pol.RequiredFreeze == 0 {
		pol.RequiredFreeze = 1
	}
	if pol.RequiredThaw == 0 {
		pol.RequiredThaw = 2
	}
	if pol.RequiredFreeze < 1 || pol.RequiredFreeze > len(pol.Operators) || pol.RequiredThaw < 2 || pol.RequiredThaw > len(pol.Operators) {
		return nil, errors.New("heal: required signatures out of range (freeze 1.., thaw 2.., at most the number of operators)")
	}
	c := &Controller{pol: pol, eng: eng, lists: lists, st: st, sims: map[string]simulation{}, cached: map[string]List{}}
	if c.st.Seen == nil {
		c.st.Seen = map[string]time.Time{}
	}
	return c, nil
}

// State returns the state to persist.
func (c *Controller) State() State { return c.st }

func refused(r Report, reason string) (Report, error) {
	r.Result, r.Reason = ResultRefused, reason
	return r, errors.New("heal: " + reason)
}

func (c *Controller) list(sha string) (List, error) {
	if l, ok := c.cached[sha]; ok {
		return l, nil
	}
	b, err := c.lists.Load(sha)
	if err != nil || Hash(b) != sha {
		return List{}, errors.New("heal: stored list missing or changed")
	}
	l, err := ParseList(b)
	if err != nil {
		return List{}, err
	}
	c.cached = map[string]List{sha: l}
	return l, nil
}

// Handle verifies and executes one signed command.
func (c *Controller) Handle(wire []byte, now time.Time) (Report, error) {
	rep := Report{Event: EventCommand, Frozen: c.st.Frozen}
	body, signers, err := signed.Verify(wire, c.pol.Operators)
	if err != nil {
		if errors.Is(err, signed.ErrBadSignature) {
			return refused(rep, ReasonBadSignature)
		}
		return refused(rep, ReasonMalformed)
	}
	var cmd Command
	if strictjson.Decode(body, &cmd) != nil {
		return refused(rep, ReasonMalformed)
	}
	rep.CommandID, rep.Seq, rep.Action, rep.Signers, rep.Why = cmd.ID, cmd.Seq, cmd.Action, signers, cmd.Reason
	if cmd.V != 1 || cmd.Cap != Capability || cmd.ID == "" || len(cmd.ID) > 128 || cmd.Seq == 0 || len(cmd.Reason) > maxReason ||
		strings.ContainsAny(cmd.Reason, "\x00\r\n") || len(cmd.Accept) > maxAccept {
		return refused(rep, ReasonMalformed)
	}
	need := 1
	switch cmd.Action {
	case ActionRelease, ActionSimulate:
	case ActionFreeze:
		need = c.pol.RequiredFreeze
	case ActionThaw:
		need = c.pol.RequiredThaw
	default:
		return refused(rep, ReasonMalformed)
	}
	iss, err1 := time.Parse(time.RFC3339, cmd.IssuedAt)
	exp, err2 := time.Parse(time.RFC3339, cmd.ExpiresAt)
	switch {
	case err1 != nil || err2 != nil:
		return refused(rep, ReasonMalformed)
	case !exp.After(iss) || exp.Sub(iss) > MaxValidity:
		return refused(rep, ReasonTooLong)
	case iss.After(now.Add(ClockSkew)):
		return refused(rep, ReasonNotYetValid)
	case !now.Before(exp):
		return refused(rep, ReasonExpired)
	case cmd.Host != c.pol.Host:
		return refused(rep, ReasonOtherHost)
	}
	c.pruneSeen(now)
	if _, dup := c.st.Seen[cmd.ID]; dup || cmd.Seq <= c.st.LastSeq {
		return refused(rep, ReasonReplay)
	}
	if len(signers) < need {
		return refused(rep, ReasonSignatures)
	}
	// Authentic and fresh: consumed even if refused below (never replayed).
	c.st.LastSeq = cmd.Seq
	c.st.Seen[cmd.ID] = exp
	switch cmd.Action {
	case ActionRelease:
		return c.release(cmd, rep)
	case ActionSimulate, ActionFreeze:
		return c.simulateOrFreeze(cmd, signers, rep, now)
	default:
		if !c.st.Frozen {
			return refused(rep, ReasonNotFrozen)
		}
		c.thaw()
		rep.Result, rep.Frozen = ResultOK, false
		return rep, nil
	}
}

func (c *Controller) thaw() {
	c.st.Frozen, c.st.FrozenAt, c.st.FrozenList, c.st.FrozenBy, c.st.FreezeID, c.st.Accepted = false, time.Time{}, "", nil, "", nil
}

// release installs a new good list from a release notice (BK-N222). The
// files on disk that match it now are copied as the good copy (BK-N220);
// a running freeze keeps its list until a new freeze names this one (BK-N241).
func (c *Controller) release(cmd Command, rep Report) (Report, error) {
	rep.ListSHA256 = cmd.ListSHA256
	if !validSHA(cmd.ListSHA256) || (cmd.Source != "pipeline" && cmd.Source != "operator") || strings.TrimSpace(cmd.Reason) == "" {
		return refused(rep, ReasonMalformed)
	}
	b, err := c.lists.Fetch(cmd.ListSHA256)
	if err != nil {
		return refused(rep, ReasonListFetch)
	}
	if Hash(b) != cmd.ListSHA256 {
		return refused(rep, ReasonListInvalid)
	}
	l, err := ParseList(b)
	if err != nil || l.Source != cmd.Source || !c.coversRoots(l) {
		return refused(rep, ReasonListInvalid)
	}
	copied, mism, err := c.eng.Capture(l)
	rep.Copied, rep.Mismatched = copied, capList(mism, 100)
	if err != nil {
		return refused(rep, ReasonListInvalid)
	}
	if err := c.lists.Save(cmd.ListSHA256, b); err != nil {
		return refused(rep, ReasonListFetch)
	}
	c.st.ListSHA256 = cmd.ListSHA256
	c.cached = map[string]List{cmd.ListSHA256: l}
	rep.Result = ResultOK
	return rep, nil
}

func capList(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

// coversRoots: the list holds exactly the declared roots.
func (c *Controller) coversRoots(l List) bool {
	if len(l.Roots) != len(c.eng.Roots) {
		return false
	}
	for _, r := range c.eng.Roots {
		found := false
		for _, lr := range l.Roots {
			found = found || lr.Root == r.Path
		}
		if !found {
			return false
		}
	}
	return true
}

func simKey(listSHA string, acc []Accepted) string {
	parts := []string{listSHA}
	for _, a := range acc {
		parts = append(parts, a.Root+"\x00"+a.Path+"\x00"+a.SHA256)
	}
	s := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(s[:])
}

func (c *Controller) simulateOrFreeze(cmd Command, signers []string, rep Report, now time.Time) (Report, error) {
	if cmd.Posture != "paranoia" {
		return refused(rep, ReasonNotParanoia) // BK-N230
	}
	if c.st.ListSHA256 == "" {
		return refused(rep, ReasonNoList)
	}
	if cmd.ListSHA256 != c.st.ListSHA256 {
		return refused(rep, ReasonOtherList)
	}
	l, err := c.list(c.st.ListSHA256)
	if err != nil {
		return refused(rep, ReasonNoList)
	}
	acc := append([]Accepted(nil), cmd.Accept...)
	sort.Slice(acc, func(i, j int) bool { return acc[i].Root+acc[i].Path < acc[j].Root+acc[j].Path })
	diffs, err := c.eng.Diff(l, nil)
	if err != nil {
		return refused(rep, ReasonScan)
	}
	extra, ok := c.acceptedEntries(acc, diffs)
	if !ok {
		return refused(rep, ReasonAccept)
	}
	key := simKey(c.st.ListSHA256, acc)
	if cmd.Action == ActionSimulate {
		ds, err := c.eng.Diff(l, extra)
		if err != nil {
			return refused(rep, ReasonScan)
		}
		p := Plan{ListSHA256: c.st.ListSHA256, Diffs: ds, Accepted: acc}
		h := PlanHash(key, ds)
		c.sims[h] = simulation{key: key, at: now}
		c.pruneSims(now)
		rep.Result, rep.Plan, rep.PlanHash = ResultOK, &p, h
		return rep, nil
	}
	s, ok := c.sims[cmd.PlanHash]
	if !ok || s.key != key || now.Sub(s.at) > PlanMaxAge {
		return refused(rep, ReasonNoPlan)
	}
	rep.PlanHash = cmd.PlanHash
	// The accepted files join the list for this freeze, with a good copy.
	for root, es := range extra {
		for _, e := range es {
			if b, err := c.eng.FS.Read(root, e.Path, MaxCopyBytes); err == nil {
				if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) == e.SHA256 && c.eng.Store != nil {
					_ = c.eng.Store.Put(e.SHA256, b) // sem cópia, o aceito só é conferido por hash
				}
			}
		}
	}
	delete(c.sims, cmd.PlanHash)
	c.st.Frozen, c.st.FrozenAt, c.st.FrozenList, c.st.FrozenBy, c.st.FreezeID, c.st.Accepted = true, now, c.st.ListSHA256, signers, cmd.ID, extra
	evs, err := c.eng.Heal(l, c.st.FrozenList, extra, now)
	c.count(evs)
	rep.Result, rep.Frozen, rep.Events, rep.ListSHA256 = ResultOK, true, evs, c.st.FrozenList
	if err != nil {
		rep.Reason = ReasonScan
	}
	return rep, nil
}

// acceptedEntries turns the operator's accepted paths into list entries
// taken from the disk now; each must still be there with the hash the
// operator saw.
func (c *Controller) acceptedEntries(acc []Accepted, diffs []Diff) (map[string][]Entry, bool) {
	if len(acc) == 0 {
		return nil, true
	}
	out := map[string][]Entry{}
	for _, a := range acc {
		var hit *Diff
		for i := range diffs {
			d := &diffs[i]
			if d.Root == a.Root && d.Path == a.Path && d.Type == fim.TypeFile && d.SHA256 == a.SHA256 && d.SHA256 != "" &&
				(d.Change == ChangeAdded || d.Change == ChangeModified) {
				hit = d
			}
		}
		if hit == nil {
			return nil, false
		}
		nodes, err := c.eng.FS.Scan(a.Root, c.eng.budget().MaxNodes, c.eng.budget().MaxHash)
		if err != nil {
			return nil, false
		}
		ok := false
		for _, n := range nodes {
			if n.Path == a.Path && n.Type == fim.TypeFile && n.SHA256 == a.SHA256 {
				out[a.Root] = append(out[a.Root], Entry{Path: n.Path, Type: n.Type, Size: n.Size, Mode: n.Mode, UID: n.UID, GID: n.GID, SHA256: n.SHA256})
				ok = true
			}
		}
		if !ok {
			return nil, false
		}
	}
	return out, true
}

func (c *Controller) count(evs []Event) {
	for _, e := range evs {
		if e.Result != ResultDone {
			continue
		}
		switch e.Action {
		case ActQuarantine:
			c.st.Quarantined++
		case ActRestore:
			c.st.Restored++
		}
	}
}

// Tick repeats the healing while frozen (BK-N233). A lost control plane
// changes nothing: the freeze stays (BK-N242).
func (c *Controller) Tick(now time.Time) *Report {
	if !c.st.Frozen {
		return nil
	}
	rep := &Report{Event: EventCycle, Result: ResultOK, Frozen: true, ListSHA256: c.st.FrozenList}
	l, err := c.list(c.st.FrozenList)
	if err != nil {
		rep.Result, rep.Reason = ResultRefused, ReasonNoList
		return rep
	}
	evs, err := c.eng.Heal(l, c.st.FrozenList, c.st.Accepted, now)
	c.count(evs)
	rep.Events = evs
	if err != nil {
		rep.Result, rep.Reason = ResultRefused, ReasonScan
	}
	if len(evs) == 0 && err == nil {
		return nil // nothing to report this cycle
	}
	return rep
}

// LocalThaw is the break-glass of BK-N242, run by root on the host.
func (c *Controller) LocalThaw() Report {
	was := c.st.Frozen
	c.thaw()
	r := Report{Event: EventLocalThaw, Result: ResultOK, Reason: ReasonBreakGlass}
	if !was {
		r.Reason = ReasonNotFrozen
	}
	return r
}

func (c *Controller) pruneSeen(now time.Time) {
	for id, exp := range c.st.Seen {
		if now.After(exp.Add(ClockSkew)) {
			delete(c.st.Seen, id)
		}
	}
	for len(c.st.Seen) >= maxSeenIDs {
		var oldest string
		var ot time.Time
		for id, exp := range c.st.Seen {
			if oldest == "" || exp.Before(ot) {
				oldest, ot = id, exp
			}
		}
		delete(c.st.Seen, oldest)
	}
}

func (c *Controller) pruneSims(now time.Time) {
	for h, s := range c.sims {
		if now.Sub(s.at) > PlanMaxAge {
			delete(c.sims, h)
		}
	}
	for len(c.sims) > maxSimulations {
		var oldest string
		var ot time.Time
		for h, s := range c.sims {
			if oldest == "" || s.at.Before(ot) {
				oldest, ot = h, s.at
			}
		}
		delete(c.sims, oldest)
	}
}
