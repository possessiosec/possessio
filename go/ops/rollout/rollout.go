// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package rollout is the server-side update guard (S-0047, BK-OP30..OP39,
// on top of S-0012). Given a candidate the update channel already verified
// (signature, CI identity, digest), it decides whether the host may start
// it, moves traffic in stages, watches health and rolls back on its own,
// before and after promotion. A version that had to be rolled back is
// marked bad: it is never installed again and is reported.
//
// The guard does not pull images nor touch containers itself: a Switcher
// does, so the same decisions drive compose, systemd or an orchestrator.
package rollout

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

// Version is a release number "MAJOR.MINOR.PATCH".
type Version struct{ Major, Minor, Patch int }

var versionRe = regexp.MustCompile(`^v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})$`)

// ParseVersion reads "1.2.3" or "v1.2.3".
func ParseVersion(s string) (Version, error) {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("rollout: versão inválida %q", s)
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return Version{a, b, c}, nil
}

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// Less orders versions.
func (v Version) Less(o Version) bool {
	if v.Major != o.Major {
		return v.Major < o.Major
	}
	if v.Minor != o.Minor {
		return v.Minor < o.Minor
	}
	return v.Patch < o.Patch
}

// Release is one version and the digest the channel signed for it.
type Release struct {
	Version  string   `json:"version"`
	Digest   string   `json:"digest"`             // sha256:... of the signed release manifest
	Services []string `json:"services,omitempty"` // services it changes; empty means all
}

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Validate checks the shape of a release.
func (r Release) Validate() error {
	if _, err := ParseVersion(r.Version); err != nil {
		return err
	}
	if !digestRe.MatchString(r.Digest) {
		return fmt.Errorf("rollout: digest inválido em %s", r.Version)
	}
	return nil
}

// Policy holds the thresholds. Zero values take the defaults.
type Policy struct {
	Stages         []int         // traffic percent per stage
	StageMin       time.Duration // minimum time per stage
	Observe        time.Duration // watch after promotion
	MinSamples     int           // per target before comparing rates
	DownAfter      int           // consecutive failed probes that count as "down"
	ErrorRateDelta float64       // canary error rate above stable by more than this rolls back
	P99Ratio       float64       // canary p99 above stable p99 times this rolls back...
	P99Floor       time.Duration // ...and above stable p99 plus this (ignores tiny absolute changes)
	SwitchTimeout  time.Duration
	// InPlace: the executor cannot run two versions side by side (one
	// Compose host), so the candidate replaces the stack in one step
	// (stages become [100]) and is judged, on the stable-side probes,
	// against the baseline recorded just before the switch. Rollback
	// during the canary therefore really switches back.
	InPlace bool
}

// Update strategies (ops.json update.strategy).
const (
	StrategyCanary  = "canary"
	StrategyInPlace = "in-place"
)

// Defaults returns the policy with every zero value filled.
func (p Policy) Defaults() Policy {
	if p.InPlace {
		p.Stages = []int{100}
	}
	if len(p.Stages) == 0 {
		p.Stages = []int{1, 5, 25, 50, 100}
	}
	if p.StageMin == 0 {
		p.StageMin = 30 * time.Minute
	}
	if p.Observe == 0 {
		p.Observe = 48 * time.Hour
	}
	if p.MinSamples == 0 {
		p.MinSamples = 20
	}
	if p.DownAfter == 0 {
		p.DownAfter = 3
	}
	if p.ErrorRateDelta == 0 {
		p.ErrorRateDelta = 0.02
	}
	if p.P99Ratio == 0 {
		p.P99Ratio = 1.5
	}
	if p.P99Floor == 0 {
		p.P99Floor = 50 * time.Millisecond
	}
	if p.SwitchTimeout == 0 {
		p.SwitchTimeout = 10 * time.Minute
	}
	return p
}

// Phases of the guard.
const (
	PhaseIdle      = "idle"
	PhaseCanary    = "canary"
	PhaseObserving = "observing"
	// PhaseHeld: a rollback could not complete or had no target. Nothing
	// moves until an operator calls Resume.
	PhaseHeld = "held"
)

// State is persisted after every decision.
type State struct {
	Current      Release   `json:"current"`
	CurrentSince time.Time `json:"current_since"` // when Current started running (BK-LG35)
	Previous     []Release `json:"previous"`      // newest first; at most two (N-1, N-2)
	Phase        string    `json:"phase"`
	Candidate    *Release  `json:"candidate,omitempty"`
	Stage        int       `json:"stage"`
	StageStarted time.Time `json:"stage_started"`
	ObserveUntil time.Time `json:"observe_until,omitempty"`
	// Baseline taken from the stable side before the canary starts; used
	// after promotion, when no stable side runs any more.
	Baseline  map[string]Baseline `json:"baseline,omitempty"`
	LastEvent string              `json:"last_event,omitempty"`
}

// Baseline is the stable reference of one probe role.
type Baseline struct {
	ErrorRate float64       `json:"error_rate"`
	P99       time.Duration `json:"p99_ns"`
}

// Bad is a version that failed in this organization.
type Bad struct {
	Version  string    `json:"version"`
	Digest   string    `json:"digest"`
	At       time.Time `json:"at"`
	Reason   string    `json:"reason"`
	Evidence string    `json:"evidence"`
	Stage    string    `json:"stage"`
	Reported bool      `json:"reported"`
}

// Event is what the caller audits and alerts on.
type Event struct {
	Type     string    `json:"type"` // refused | deferred | canary-started | advanced | promoted | stable | rollback | marked-bad | rollback-impossible
	Version  string    `json:"version,omitempty"`
	To       string    `json:"to,omitempty"`
	Percent  int       `json:"percent,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Evidence string    `json:"evidence,omitempty"`
	At       time.Time `json:"at"`
}

// Switcher applies decisions to the running stack.
type Switcher interface {
	StartCanary(ctx context.Context, r Release) error
	SetWeight(ctx context.Context, r Release, percent int) error
	Promote(ctx context.Context, r Release) error
	Rollback(ctx context.Context, to Release, from Release) error
}

// FileSwitcher hands each switch to the executor that runs the stack (the
// compose helper, systemd, an orchestrator) through files, so this agent
// needs no privilege over containers and runs no program itself:
//
//	DIR/request-SEQ.json  {"seq","action","version","digest","percent","from"}
//	DIR/result-SEQ.json   {"seq","ok","error"}   written by the executor
//
// action is canary, weight, promote or rollback. Values were validated
// before. A missing result within the timeout is a failure.
type FileSwitcher struct {
	Dir     string
	Timeout time.Duration
	Poll    time.Duration
	Now     func() time.Time
}

// SwitchRequest is one request file.
type SwitchRequest struct {
	Seq     int64  `json:"seq"`
	Action  string `json:"action"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
	Percent int    `json:"percent,omitempty"`
	From    string `json:"from,omitempty"`
	Service string `json:"service,omitempty"` // restart only
}

// SwitchResult is the executor's answer.
type SwitchResult struct {
	Seq   int64  `json:"seq"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (f FileSwitcher) do(ctx context.Context, req SwitchRequest) error {
	now := time.Now
	if f.Now != nil {
		now = f.Now
	}
	req.Seq = now().UnixNano()
	name := fmt.Sprintf("request-%d.json", req.Seq)
	if err := writeJSON(filepath.Join(f.Dir, name), req); err != nil {
		return err
	}
	to, poll := f.Timeout, f.Poll
	if to <= 0 {
		to = 10 * time.Minute
	}
	if poll <= 0 {
		poll = time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	t := time.NewTicker(poll)
	defer t.Stop()
	res := filepath.Join(f.Dir, fmt.Sprintf("result-%d.json", req.Seq))
	for {
		var r SwitchResult
		err := readJSON(res, &r)
		if err == nil {
			_ = os.Remove(res)
			if r.Seq != req.Seq {
				return fmt.Errorf("rollout: resposta de outra troca (%d)", r.Seq)
			}
			if !r.OK {
				return fmt.Errorf("rollout: %s %s recusado pelo executor: %s", req.Action, req.Version, r.Error)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			_ = os.Remove(filepath.Join(f.Dir, name))
			return fmt.Errorf("rollout: %s %s sem resposta do executor em %s", req.Action, req.Version, to)
		case <-t.C:
		}
	}
}

func (f FileSwitcher) StartCanary(ctx context.Context, r Release) error {
	return f.do(ctx, SwitchRequest{Action: "canary", Version: r.Version, Digest: r.Digest})
}
func (f FileSwitcher) SetWeight(ctx context.Context, r Release, p int) error {
	return f.do(ctx, SwitchRequest{Action: "weight", Version: r.Version, Digest: r.Digest, Percent: p})
}
func (f FileSwitcher) Promote(ctx context.Context, r Release) error {
	return f.do(ctx, SwitchRequest{Action: "promote", Version: r.Version, Digest: r.Digest})
}

// Restart asks the executor to restart one hung service (BK-LG40). The
// version is the one running, so the executor restarts, never replaces.
func (f FileSwitcher) Restart(ctx context.Context, service string, running Release) error {
	return f.do(ctx, SwitchRequest{Action: "restart", Service: service, Version: running.Version, Digest: running.Digest})
}

func (f FileSwitcher) Rollback(ctx context.Context, to, from Release) error {
	return f.do(ctx, SwitchRequest{Action: "rollback", Version: to.Version, Digest: to.Digest, From: from.Version})
}

// Guard ties state, policy, the bad list and the switcher together.
type Guard struct {
	Dir      string // holds state.json and bad.json, mode 0700
	Policy   Policy
	Switcher Switcher
	Now      func() time.Time

	st  State
	bad []Bad
}

// Open loads or creates the guard's files. current is used only when no
// state exists yet (first run after install).
func Open(dir string, p Policy, sw Switcher, current Release) (*Guard, error) {
	if err := current.Validate(); err != nil {
		return nil, err
	}
	g := &Guard{Dir: dir, Policy: p.Defaults(), Switcher: sw}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := readJSON(filepath.Join(dir, "state.json"), &g.st); errors.Is(err, os.ErrNotExist) {
		g.st = State{Current: current, CurrentSince: g.now(), Phase: PhaseIdle}
		if err := g.save(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := readJSON(filepath.Join(dir, "bad.json"), &g.bad); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return g, nil
}

func (g *Guard) now() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

// State returns a copy of the current state.
func (g *Guard) State() State { return g.st }

// BadList returns the versions marked bad.
func (g *Guard) BadList() []Bad { return append([]Bad(nil), g.bad...) }

// IsBad says whether a version or digest is marked bad.
func (g *Guard) IsBad(r Release) bool {
	for _, b := range g.bad {
		if b.Version == r.Version || b.Digest == r.Digest {
			return true
		}
	}
	return false
}

// MarkReported records that a bad version was reported upstream.
func (g *Guard) MarkReported(version string) error {
	for i := range g.bad {
		if g.bad[i].Version == version {
			g.bad[i].Reported = true
		}
	}
	return writeJSON(filepath.Join(g.Dir, "bad.json"), g.bad)
}

// CapacityCheck answers whether the host can run the canary of the
// services a release changes; it returns the exact shortfall otherwise.
type CapacityCheck func(services []string) (ok bool, shortfall string)

// Offer proposes a verified candidate. It is refused when it is not newer
// than what runs (anti-downgrade), when it is marked bad, or while another
// update is in flight; it is deferred, with the exact shortfall, when the
// host cannot run the canary next to the current version (BK-OP03).
func (g *Guard) Offer(ctx context.Context, c Release, capacity CapacityCheck, stable []Stats) []Event {
	now := g.now()
	ev := func(typ, reason string) []Event {
		return []Event{{Type: typ, Version: c.Version, Reason: reason, At: now}}
	}
	if err := c.Validate(); err != nil {
		return ev("refused", err.Error())
	}
	if g.st.Phase != PhaseIdle {
		return ev("refused", "outra atualização em andamento ("+g.st.Phase+")")
	}
	cv, _ := ParseVersion(c.Version)
	cur, _ := ParseVersion(g.st.Current.Version)
	if !cur.Less(cv) {
		return ev("refused", "não é mais nova que a versão em execução "+g.st.Current.Version)
	}
	if g.IsBad(c) {
		return ev("refused", "versão marcada como ruim nesta organização")
	}
	if capacity != nil {
		if ok, why := capacity(c.Services); !ok {
			return ev("deferred", why)
		}
	}
	if err := g.Switcher.StartCanary(ctx, c); err != nil {
		return ev("refused", "o canário não subiu: "+err.Error())
	}
	cc := c
	g.st.Candidate = &cc
	g.st.Phase = PhaseCanary
	g.st.Stage = 0
	g.st.StageStarted = now
	g.st.Baseline = baselineOf(stable)
	if err := g.SetWeightNow(ctx); err != nil {
		return g.rollback(ctx, "o primeiro degrau de tráfego falhou", err.Error(), "canário 0%")
	}
	g.st.LastEvent = "canary-started"
	_ = g.save()
	return []Event{{Type: "canary-started", Version: c.Version, Percent: g.Policy.Stages[0], At: now}}
}

// SetWeightNow applies the weight of the current stage.
func (g *Guard) SetWeightNow(ctx context.Context) error {
	return g.Switcher.SetWeight(ctx, *g.st.Candidate, g.Policy.Stages[g.st.Stage])
}

func baselineOf(stable []Stats) map[string]Baseline {
	out := map[string]Baseline{}
	agg := map[string][]Stats{}
	for _, s := range stable {
		if s.Target.Side == SideStable {
			agg[s.Target.Role] = append(agg[s.Target.Role], s)
		}
	}
	for role, l := range agg {
		var b Baseline
		for _, s := range l {
			if s.ErrorRate > b.ErrorRate {
				b.ErrorRate = s.ErrorRate
			}
			if s.P99 > b.P99 {
				b.P99 = s.P99
			}
		}
		out[role] = b
	}
	return out
}

// Verdict is the health judgement of one side against its reference.
type Verdict struct {
	Healthy  bool
	Reason   string
	Evidence string
}

// Judge compares the canary side (or, while observing, the promoted
// version) to the stable side, or to the baseline when no stable side runs.
func (g *Guard) Judge(stats []Stats, side string) Verdict {
	p := g.Policy
	ref := map[string]Baseline{}
	for role, b := range g.st.Baseline {
		ref[role] = b
	}
	if side == SideCanary && p.InPlace {
		// One stack: the stable-side probes now reach the candidate, and
		// the only fair reference is the baseline taken before the switch.
		side = SideStable
	} else if side == SideCanary {
		for role, b := range baselineOf(stats) {
			ref[role] = b // live stable side wins over the snapshot
		}
	}
	for _, s := range stats {
		if s.Target.Side != side {
			continue
		}
		if s.ConsecutiveBad >= p.DownAfter {
			what := map[string]string{RoleApp: "aplicação protegida fora do ar", RoleGate: "gate sem responder", RoleEdge: "borda sem responder"}[s.Target.Role]
			return Verdict{false, what, fmt.Sprintf("%s: %d sondas seguidas falharam", s.Target.Name, s.ConsecutiveBad)}
		}
		if s.Samples < p.MinSamples {
			continue
		}
		b := ref[s.Target.Role]
		if s.ErrorRate > b.ErrorRate+p.ErrorRateDelta {
			return Verdict{false, "taxa de erro subiu", fmt.Sprintf("%s: %.1f%% de erro, referência %.1f%% (limite +%.1f pontos)",
				s.Target.Name, s.ErrorRate*100, b.ErrorRate*100, p.ErrorRateDelta*100)}
		}
		if b.P99 > 0 && float64(s.P99) > float64(b.P99)*p.P99Ratio && s.P99 > b.P99+p.P99Floor {
			return Verdict{false, "latência subiu", fmt.Sprintf("%s: p99 %s, referência %s (limite %.1fx e +%s)",
				s.Target.Name, s.P99.Round(time.Millisecond), b.P99.Round(time.Millisecond), p.P99Ratio, p.P99Floor)}
		}
	}
	return Verdict{Healthy: true}
}

// Tick is called on every health round. It rolls back on bad health,
// advances stages, promotes, and ends the observation window.
func (g *Guard) Tick(ctx context.Context, stats []Stats) []Event {
	now := g.now()
	switch g.st.Phase {
	case PhaseCanary:
		if v := g.Judge(stats, SideCanary); !v.Healthy {
			return g.rollback(ctx, v.Reason, v.Evidence, fmt.Sprintf("canário %d%%", g.Policy.Stages[g.st.Stage]))
		}
		if now.Sub(g.st.StageStarted) < g.Policy.StageMin {
			return nil
		}
		c := *g.st.Candidate
		if g.st.Stage+1 < len(g.Policy.Stages) {
			g.st.Stage++
			g.st.StageStarted = now
			if err := g.SetWeightNow(ctx); err != nil {
				return g.rollback(ctx, "falha ao mover o tráfego", err.Error(), fmt.Sprintf("canário %d%%", g.Policy.Stages[g.st.Stage]))
			}
			g.st.LastEvent = "advanced"
			_ = g.save()
			return []Event{{Type: "advanced", Version: c.Version, Percent: g.Policy.Stages[g.st.Stage], At: now}}
		}
		if err := g.Switcher.Promote(ctx, c); err != nil {
			return g.rollback(ctx, "falha ao promover", err.Error(), "promoção")
		}
		g.st.Previous = append([]Release{g.st.Current}, g.st.Previous...)
		if len(g.st.Previous) > 2 {
			g.st.Previous = g.st.Previous[:2]
		}
		g.st.Current, g.st.CurrentSince = c, now
		g.st.Candidate = nil
		g.st.Phase = PhaseObserving
		g.st.ObserveUntil = now.Add(g.Policy.Observe)
		g.st.LastEvent = "promoted"
		_ = g.save()
		return []Event{{Type: "promoted", Version: c.Version, At: now}}
	case PhaseObserving:
		if v := g.Judge(stats, SideStable); !v.Healthy {
			return g.rollback(ctx, v.Reason, v.Evidence, "observação depois da promoção")
		}
		if now.Before(g.st.ObserveUntil) {
			return nil
		}
		g.st.Phase = PhaseIdle
		g.st.LastEvent = "stable"
		_ = g.save()
		return []Event{{Type: "stable", Version: g.st.Current.Version, At: now}}
	}
	return nil
}

// rollback goes back to the last good version, marks the failed one bad and
// says why. During the canary the stable side still runs: the canary is
// just dropped. After promotion it returns to N-1, skipping any version
// marked bad; with none left it stays and asks for a human.
func (g *Guard) rollback(ctx context.Context, reason, evidence, stage string) []Event {
	now := g.now()
	var failed, to Release
	var rest []Release
	if g.st.Phase == PhaseCanary && g.st.Candidate != nil {
		failed, to, rest = *g.st.Candidate, g.st.Current, g.st.Previous
	} else {
		failed = g.st.Current
		found := false
		for i, p := range g.st.Previous {
			if !g.IsBad(p) && p.Version != failed.Version {
				to, rest, found = p, g.st.Previous[i+1:], true
				break
			}
		}
		if !found {
			g.markBad(failed, reason, evidence, stage, now)
			g.st.Phase = PhaseHeld
			g.st.LastEvent = "rollback-impossible"
			_ = g.save()
			return []Event{{Type: "marked-bad", Version: failed.Version, Reason: reason, Evidence: evidence, At: now},
				{Type: "rollback-impossible", Version: failed.Version, Reason: "nenhuma versão boa guardada para voltar", At: now}}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, g.Policy.SwitchTimeout)
	defer cancel()
	err := g.Switcher.Rollback(ctx, to, failed)
	g.markBad(failed, reason, evidence, stage, now)
	evs := []Event{{Type: "rollback", Version: failed.Version, To: to.Version, Reason: reason, Evidence: evidence, At: now},
		{Type: "marked-bad", Version: failed.Version, Reason: reason, At: now}}
	if err != nil {
		evs = append(evs, Event{Type: "rollback-impossible", Version: failed.Version, To: to.Version, Reason: "a volta falhou: " + err.Error(), At: now})
		g.st.Phase = PhaseHeld
		g.st.LastEvent = "rollback-impossible"
		_ = g.save()
		return evs
	}
	if g.st.Current.Version != to.Version {
		g.st.CurrentSince = now
	}
	g.st.Current, g.st.Previous = to, rest
	g.st.Candidate = nil
	g.st.Phase = PhaseIdle
	g.st.LastEvent = "rollback"
	_ = g.save()
	return evs
}

// Resume ends a hold after an operator fixed the stack by hand, stating
// which release now runs. A bad release cannot be declared current.
func (g *Guard) Resume(running Release) error {
	if err := running.Validate(); err != nil {
		return err
	}
	if g.st.Phase != PhaseHeld {
		return errors.New("rollout: não há retenção para liberar")
	}
	if g.IsBad(running) {
		return errors.New("rollout: a versão informada está marcada como ruim")
	}
	if g.st.Current.Version != running.Version {
		g.st.CurrentSince = g.now()
	}
	g.st.Current, g.st.Candidate, g.st.Phase, g.st.LastEvent = running, nil, PhaseIdle, "resumed"
	return g.save()
}

func (g *Guard) markBad(r Release, reason, evidence, stage string, at time.Time) {
	if g.IsBad(r) {
		return
	}
	g.bad = append(g.bad, Bad{Version: r.Version, Digest: r.Digest, At: at, Reason: reason, Evidence: evidence, Stage: stage})
	_ = writeJSON(filepath.Join(g.Dir, "bad.json"), g.bad)
}

func (g *Guard) save() error { return writeJSON(filepath.Join(g.Dir, "state.json"), g.st) }

func readJSON(path string, v interface{}) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return err
	}
	if len(b) > 1<<20 {
		return fmt.Errorf("rollout: %s grande demais", filepath.Base(path))
	}
	return json.Unmarshal(b, v)
}

// writeJSON replaces a file atomically, mode 0600.
func writeJSON(path string, v interface{}) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
