// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package fence is the core of possessio-fence: it verifies signed
// commands from the control plane and, within a fixed scope, installs one
// firewall rule per application port that lets only the gate in
// (BK-N110..N125). It simulates before it applies, rolls back by itself
// when nobody confirms or the gate stops answering, and reports every step.
package fence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"

	"possessio/sensor/internal/netconn"
	"possessio/sensor/internal/outbound"
	"possessio/sensor/internal/sockowner"
	"possessio/sensor/internal/strictjson"
)

// Results, events and reasons reported upstream.
const (
	ResultOK      = "ok"
	ResultRefused = "refused"

	EventCommand        = "fence_command"
	EventRolledBack     = "rolled_back"
	EventDriftReapplied = "drift_reapplied"
	EventCleared        = "cleared"
	EventStart          = "start"
	EventPolicy         = "policy"

	ReasonMalformed    = "malformed"
	ReasonBadSignature = "bad_signature"
	ReasonExpired      = "expired"
	ReasonNotYetValid  = "not_yet_valid"
	ReasonTooLong      = "validity_too_long"
	ReasonOtherHost    = "other_host"
	ReasonReplay       = "replay"
	ReasonSignatures   = "not_enough_signatures"
	ReasonScope        = "out_of_scope"
	ReasonNoPlan       = "no_matching_simulation"
	ReasonLockout      = "allowed_source_not_seen"
	ReasonNotActive    = "no_active_rule"
	ReasonBackend      = "backend_failed"
	ReasonNotConfirmed = "not_confirmed"
	// ReasonConfirmClosed: confirm chegou depois de ConfirmBy (P-C).
	ReasonConfirmClosed = "confirm_window_closed"
	ReasonHealth        = "health"
	ReasonBreakGlass    = "local_clear"
)

// Limits (BK-N112, BK-N115, BK-N117, BK-N118).
const (
	MaxValidity    = 15 * time.Minute
	ClockSkew      = 2 * time.Minute
	PlanMaxAge     = 30 * time.Minute
	DefaultConfirm = 5 * time.Minute
	MaxConfirm     = 30 * time.Minute
	HealthFailures = 3
	maxSeenIDs     = 4096
	maxSimulations = 32
)

// Policy is the local, root-owned configuration (BK-N113, BK-N114).
type Policy struct {
	Host          string
	Ports         []uint16
	Operators     map[string]ed25519.PublicKey
	RequiredApply int
	ConfirmWindow time.Duration
	// Egress enables the egress capability of host-containment.md §4; nil
	// leaves it off and egress commands are refused.
	Egress *EgressPolicy
}

// Active is a rule the fence installed.
type Active struct {
	Port      uint16    `json:"port"`
	Allow     []string  `json:"allow"`
	AppliedAt time.Time `json:"applied_at"`
	ConfirmBy time.Time `json:"confirm_by"`
	Confirmed bool      `json:"confirmed"`
	// Previous é a regra confirmada que esta provisória substituiu; volta no rollback por falta de confirm
	// ou falha do backend, para a porta nunca ficar aberta (P-B).
	Previous *Active `json:"previous,omitempty"`
}

// State survives restarts: replay protection and installed rules.
type State struct {
	LastSeq uint64               `json:"last_seq"`
	Seen    map[string]time.Time `json:"seen,omitempty"`
	Active  map[uint16]*Active   `json:"active,omitempty"`
	// Egress is the installed egress policy; EgressSeen the fence's own
	// observation of outbound connections (BK-N215).
	Egress     *EgressActive  `json:"egress,omitempty"`
	EgressSeen outbound.State `json:"egress_seen,omitempty"`
}

// Plan is what a simulation would do (BK-N115).
type Plan struct {
	Backend           string     `json:"backend"`
	Port              uint16     `json:"port"`
	Allow             []string   `json:"allow"`
	Commands          [][]string `json:"commands"`
	WouldBlock        []string   `json:"would_block"`
	AllowedSourceSeen bool       `json:"allowed_source_seen"`
}

// Ran is one executed argument vector.
type Ran struct {
	Argv  []string `json:"argv"`
	Exit  int      `json:"exit"`
	Error string   `json:"error,omitempty"`
}

// Report is one auditable step (BK-N121).
type Report struct {
	Event     string   `json:"event"`
	Result    string   `json:"result"`
	Reason    string   `json:"reason,omitempty"`
	CommandID string   `json:"command_id,omitempty"`
	Seq       uint64   `json:"seq,omitempty"`
	Action    string   `json:"action,omitempty"`
	Signers   []string `json:"signers,omitempty"`
	Port      uint16   `json:"port,omitempty"`
	Plan      *Plan    `json:"plan,omitempty"`
	// Capability is "egress" for the egress capability; empty for inbound.
	Capability string         `json:"capability,omitempty"`
	EgressPlan *EgressPlan    `json:"egress_plan,omitempty"`
	PlanHash   string         `json:"plan_hash,omitempty"`
	Ran        []Ran          `json:"ran,omitempty"`
	Policy     *PolicySummary `json:"policy,omitempty"`
}

// PolicySummary is what the fence tells the panel about its local policy:
// which operator keys it accepts and how many signatures an apply needs.
// Fingerprints only; the policy itself stays root-owned on the server.
type PolicySummary struct {
	Host           string         `json:"host"`
	Ports          []uint16       `json:"ports"`
	RequiredApply  int            `json:"required_apply"`
	ConfirmSeconds int            `json:"confirm_seconds"`
	Operators      []OperatorKey  `json:"operators"`
	Egress         *EgressSummary `json:"egress,omitempty"`
}

// OperatorKey is an operator id and the SHA-256 of its Ed25519 public key.
type OperatorKey struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

type simulation struct {
	key  string
	at   time.Time
	plan Plan
}

// Fence executes commands. It is not safe for concurrent use.
type Fence struct {
	policy  Policy
	backend Backend
	run     Runner
	st      State
	ports   map[uint16]bool
	sims    map[string]simulation
	last    string
	fails   int

	// Conns lists established connections (netconn.Established by default).
	Conns func() []netconn.Conn
	// Health reports whether the control plane and, when configured, the
	// health URL through the gate answer (BK-N118). Nil means healthy.
	Health func() bool
	// Listen and Owners feed the egress observation: listening ports tell
	// outbound from inbound, owners name the executable of a socket.
	Listen     func() (map[uint16]bool, error)
	Owners     func(map[uint64]bool) map[uint64]string
	egressSims map[string]egressSim
}

// New checks the local policy and restores state.
func New(pol Policy, b Backend, run Runner, st State) (*Fence, error) {
	if pol.Host == "" || (len(pol.Ports) == 0 && pol.Egress == nil) || len(pol.Operators) == 0 || b == nil || run == nil {
		return nil, errors.New("fence: host, ports (or egress), operators, backend and runner are required")
	}
	if pol.RequiredApply == 0 {
		pol.RequiredApply = 1
	}
	if pol.RequiredApply < 1 || pol.RequiredApply > len(pol.Operators) {
		return nil, errors.New("fence: required signatures must be between 1 and the number of operators")
	}
	if pol.ConfirmWindow == 0 {
		pol.ConfirmWindow = DefaultConfirm
	}
	if pol.ConfirmWindow < time.Minute || pol.ConfirmWindow > MaxConfirm {
		return nil, errors.New("fence: confirm window must be between 1 and 30 minutes")
	}
	if ep := pol.Egress; ep != nil {
		if ep.Backend == nil || len(ep.Resolvers) == 0 {
			return nil, errors.New("fence: egress needs a backend and at least one configured resolver")
		}
		if ep.RequiredLoosen == 0 {
			ep.RequiredLoosen = 2
		}
		if ep.RequiredLoosen < 1 || ep.RequiredLoosen > MaxSigsLoosen {
			return nil, errors.New("fence: egress required_loosen must be between 1 and 8")
		}
	}
	f := &Fence{policy: pol, backend: b, run: run, ports: map[uint16]bool{}, sims: map[string]simulation{}, egressSims: map[string]egressSim{}}
	for _, p := range pol.Ports {
		if p == 0 || forbidden[p] {
			return nil, errors.New("fence: port 0, 22, 3389, 5985 and 5986 cannot be fenced")
		}
		f.ports[p] = true
	}
	for k, pub := range pol.Operators {
		if len(pub) != ed25519.PublicKeySize || k == "" {
			return nil, errors.New("fence: bad operator key")
		}
	}
	f.st = copyState(st)
	f.Conns = func() []netconn.Conn { cs, _ := netconn.Established(); return cs }
	f.Listen = netconn.Listening
	f.Owners = func(want map[uint64]bool) map[uint64]string { return sockowner.Lookup("/proc", want) }
	return f, nil
}

func copyState(s State) State {
	out := State{LastSeq: s.LastSeq, Seen: map[string]time.Time{}, Active: map[uint16]*Active{}, Egress: copyEgress(s.Egress), EgressSeen: copySeen(s.EgressSeen)}
	for k, v := range s.Seen {
		out.Seen[k] = v
	}
	for k, v := range s.Active {
		a := *v
		a.Allow = append([]string(nil), v.Allow...)
		out.Active[k] = &a
	}
	return out
}

// State returns a copy of the state to persist.
func (f *Fence) State() State { return copyState(f.st) }

// LastPlanHash is the hash of the latest simulation.
func (f *Fence) LastPlanHash() string { return f.last }

func refused(r Report, reason string) (Report, error) {
	r.Result, r.Reason = ResultRefused, reason
	return r, errors.New("fence: " + reason)
}

// Handle verifies and executes one signed command.
func (f *Fence) Handle(wire []byte, now time.Time) (Report, error) {
	rep := Report{Event: EventCommand}
	c, signers, reason := verify(wire, f.policy.Operators)
	if reason != "" {
		return refused(rep, reason)
	}
	rep.CommandID, rep.Seq, rep.Action, rep.Signers, rep.Port = c.ID, c.Seq, c.Action, signers, c.Rule.Port
	if c.V != 1 || c.ID == "" || len(c.ID) > 128 || c.Seq == 0 {
		return refused(rep, ReasonMalformed)
	}
	switch c.Action {
	case ActionSimulate, ActionApply, ActionConfirm, ActionRemove:
	default:
		return refused(rep, ReasonMalformed)
	}
	iss, err1 := time.Parse(time.RFC3339, c.IssuedAt)
	exp, err2 := time.Parse(time.RFC3339, c.ExpiresAt)
	switch {
	case err1 != nil || err2 != nil:
		return refused(rep, ReasonMalformed)
	case !exp.After(iss) || exp.Sub(iss) > MaxValidity:
		return refused(rep, ReasonTooLong)
	case iss.After(now.Add(ClockSkew)):
		return refused(rep, ReasonNotYetValid)
	case !now.Before(exp):
		return refused(rep, ReasonExpired)
	case c.Host != f.policy.Host:
		return refused(rep, ReasonOtherHost)
	}
	f.pruneSeen(now)
	if _, dup := f.st.Seen[c.ID]; dup || c.Seq <= f.st.LastSeq {
		return refused(rep, ReasonReplay)
	}
	need := 1
	if c.Action == ActionApply {
		need = f.policy.RequiredApply
	}
	if c.Egress != nil {
		need = f.egressNeed(c)
	}
	if len(signers) < need {
		return refused(rep, ReasonSignatures)
	}
	// From here the command is authentic and fresh: it is consumed even if
	// refused below, so it can never be replayed.
	f.st.LastSeq = c.Seq
	f.st.Seen[c.ID] = exp
	if c.Egress != nil {
		return f.handleEgress(c, rep, now)
	}
	var n Normalized
	if c.Action == ActionSimulate || c.Action == ActionApply || c.Action == ActionConfirm {
		nn, err := normalize(c.Rule)
		if err != nil || !f.ports[nn.Port] {
			return refused(rep, ReasonScope)
		}
		n = nn
	} else if !f.ports[c.Rule.Port] {
		return refused(rep, ReasonScope)
	}
	switch c.Action {
	case ActionSimulate:
		p := f.plan(n)
		h := hashPlan(p)
		f.sims[h] = simulation{key: n.key(), at: now, plan: p}
		f.last = h
		f.pruneSims(now)
		rep.Result, rep.Plan, rep.PlanHash = ResultOK, &p, h
		return rep, nil
	case ActionApply:
		s, ok := f.sims[c.PlanHash]
		if !ok || s.key != n.key() || now.Sub(s.at) > PlanMaxAge || s.plan.Backend != f.backend.Name() {
			return refused(rep, ReasonNoPlan)
		}
		rep.PlanHash = c.PlanHash
		if !s.plan.AllowedSourceSeen && !c.AcceptUnseenGate {
			return refused(rep, ReasonLockout)
		}
		prev := f.confirmedBase(n.Port)
		ran, err := f.install(n)
		rep.Ran = ran
		if err != nil {
			rep.Ran = append(rep.Ran, f.restore(n.Port, prev)...)
			return refused(rep, ReasonBackend)
		}
		delete(f.sims, c.PlanHash)
		f.st.Active[n.Port] = &Active{Port: n.Port, Allow: n.Allow(), AppliedAt: now, ConfirmBy: now.Add(f.policy.ConfirmWindow), Previous: prev}
		rep.Result = ResultOK
		return rep, nil
	case ActionConfirm:
		a := f.st.Active[n.Port]
		if a == nil || strings.Join(a.Allow, ",") != strings.Join(n.Allow(), ",") {
			return refused(rep, ReasonNotActive)
		}
		if a.Confirmed {
			// Regra já confirmada: a janela era da provisória. Um confirm repetido não muda nada, e nunca a tira.
			rep.Result = ResultOK
			return rep, nil
		}
		if now.After(a.ConfirmBy) {
			rr := f.rollback(n.Port, ReasonConfirmClosed)
			rep.Ran = rr.Ran
			return refused(rep, ReasonConfirmClosed)
		}
		a.Confirmed = true
		a.Previous = nil
		f.fails = 0
		rep.Result = ResultOK
		return rep, nil
	default: // remove
		rep.Ran = f.uninstall(c.Rule.Port)
		delete(f.st.Active, c.Rule.Port)
		rep.Result = ResultOK
		return rep, nil
	}
}

func (f *Fence) pruneSeen(now time.Time) {
	for id, exp := range f.st.Seen {
		if now.After(exp.Add(ClockSkew)) {
			delete(f.st.Seen, id)
		}
	}
	for len(f.st.Seen) >= maxSeenIDs {
		var oldest string
		var ot time.Time
		for id, exp := range f.st.Seen {
			if oldest == "" || exp.Before(ot) {
				oldest, ot = id, exp
			}
		}
		delete(f.st.Seen, oldest)
	}
}

func (f *Fence) pruneSims(now time.Time) {
	for h, s := range f.sims {
		if now.Sub(s.at) > PlanMaxAge {
			delete(f.sims, h)
		}
	}
	for len(f.sims) > maxSimulations {
		var oldest string
		var ot time.Time
		for h, s := range f.sims {
			if oldest == "" || s.at.Before(ot) {
				oldest, ot = h, s.at
			}
		}
		delete(f.sims, oldest)
	}
}

func (f *Fence) plan(n Normalized) Plan {
	p := Plan{Backend: f.backend.Name(), Port: n.Port, Allow: n.Allow(), Commands: f.backend.ApplyCmds(n), WouldBlock: []string{}}
	seen := map[netip.Addr]bool{}
	var conns []netconn.Conn
	if f.Conns != nil {
		conns = f.Conns()
	}
	for _, c := range conns {
		if c.Local.Port() != n.Port {
			continue
		}
		a := c.Remote.Addr().Unmap()
		if n.allows(a) {
			if !a.IsLoopback() {
				p.AllowedSourceSeen = true
			}
			continue
		}
		if !seen[a] {
			seen[a] = true
			p.WouldBlock = append(p.WouldBlock, a.String())
		}
	}
	sort.Strings(p.WouldBlock)
	return p
}

func hashPlan(p Plan) string {
	b, _ := strictjson.Marshal(p)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (f *Fence) exec(argv []string) (Ran, []byte, error) {
	out, err := f.run.Run(argv)
	r := Ran{Argv: argv, Exit: exitCode(err)}
	if err != nil {
		r.Error = err.Error()
		if r.Exit == 0 {
			r.Exit = -1
		}
	}
	return r, out, err
}

// install removes any leftover of the port's rule, then applies it,
// stopping at the first failure.
func (f *Fence) install(n Normalized) ([]Ran, error) {
	ran := f.uninstall(n.Port)
	for _, argv := range f.backend.ApplyCmds(n) {
		r, _, err := f.exec(argv)
		ran = append(ran, r)
		if err != nil {
			return ran, err
		}
	}
	return ran, nil
}

// uninstall runs every removal command; errors only mean "was not there".
func (f *Fence) uninstall(port uint16) []Ran {
	var ran []Ran
	for _, argv := range f.backend.RemoveCmds(port) {
		r, _, _ := f.exec(argv)
		ran = append(ran, r)
	}
	return ran
}

func (f *Fence) present(port uint16) (bool, []Ran) {
	var ran []Ran
	for _, argv := range f.backend.CheckCmds(port) {
		r, out, err := f.exec(argv)
		ran = append(ran, r)
		if err != nil {
			return false, ran
		}
		if m := f.backend.Marker(port); m != "" && !hasLineEnding(string(out), m) {
			return false, ran
		}
	}
	return true, ran
}

// hasLineEnding reports whether a line of out ends with m, so that the
// chain of port 80 is not mistaken for the chain of port 8080.
func hasLineEnding(out, m string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasSuffix(strings.TrimSpace(l), m) {
			return true
		}
	}
	return false
}

func (a *Active) normalized() (Normalized, error) {
	return normalize(Rule{Port: a.Port, Proto: "tcp", Allow: a.Allow})
}

// Tick runs the timers: unconfirmed rules past their window are removed,
// confirmed rules are health-checked and reapplied if a reload removed
// them (BK-N117, BK-N118, BK-N120).
func (f *Fence) Tick(now time.Time) []Report {
	var out []Report
	healthy := true
	checked := false
	health := func() bool {
		if !checked {
			checked = true
			healthy = f.Health == nil || f.Health()
			if healthy {
				f.fails = 0
			} else {
				f.fails++
			}
		}
		return healthy
	}
	for _, port := range f.activePorts() {
		if !f.ports[port] {
			out = append(out, f.dropOutOfScope(port))
			continue
		}
		a := f.st.Active[port]
		if !a.Confirmed {
			if now.After(a.ConfirmBy) {
				out = append(out, f.rollback(port, ReasonNotConfirmed))
			}
			continue
		}
		if !health() {
			if f.fails >= HealthFailures {
				out = append(out, f.rollback(port, ReasonHealth))
			}
			continue
		}
		ok, ran := f.present(port)
		if ok {
			continue
		}
		n, err := a.normalized()
		rep := Report{Event: EventDriftReapplied, Result: ResultOK, Port: port, Ran: ran}
		if err == nil {
			r2, ierr := f.install(n)
			rep.Ran = append(rep.Ran, r2...)
			err = ierr
		}
		if err != nil {
			rep.Result, rep.Reason = ResultRefused, ReasonBackend
		}
		out = append(out, rep)
	}
	out = append(out, f.egressTick(now, health)...)
	if f.fails >= HealthFailures {
		f.fails = 0
	}
	return out
}

func (f *Fence) activePorts() []uint16 {
	ps := make([]uint16, 0, len(f.st.Active))
	for p := range f.st.Active {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i] < ps[j] })
	return ps
}

// rollback desfaz a regra provisória. Por falta de confirm (ou confirm atrasado), volta à regra confirmada que
// ela substituiu (P-B); por saúde, remove tudo.
func (f *Fence) rollback(port uint16, reason string) Report {
	var prev *Active
	if a := f.st.Active[port]; a != nil && reason != ReasonHealth && !a.Confirmed {
		prev = a.Previous
	}
	return Report{Event: EventRolledBack, Result: ResultOK, Reason: reason, Port: port, Ran: f.restore(port, prev)}
}

// confirmedBase é a regra confirmada sob a porta: a ativa, se confirmada, ou a que a provisória ativa substituiu.
func (f *Fence) confirmedBase(port uint16) *Active {
	a := f.st.Active[port]
	if a == nil {
		return nil
	}
	if a.Confirmed {
		c := *a
		c.Previous = nil
		return &c
	}
	return a.Previous
}

// restore tira a regra da porta e reinstala prev, se houver; sem prev ou se a reinstalação falhar, a porta fica
// sem regra da fence, como antes de qualquer apply.
func (f *Fence) restore(port uint16, prev *Active) []Ran {
	if prev == nil {
		ran := f.uninstall(port)
		delete(f.st.Active, port)
		return ran
	}
	n, err := prev.normalized()
	if err == nil {
		var ran []Ran
		if ran, err = f.install(n); err == nil {
			p := *prev
			p.Previous = nil
			f.st.Active[port] = &p
			return ran
		}
	}
	ran := f.uninstall(port)
	delete(f.st.Active, port)
	return ran
}

// Start reinstalls confirmed rules after a restart and removes provisional
// ones, which must never outlive the process that was timing them
// (BK-N120). A rule on a port that left the local ports is never reapplied:
// it is removed and reported as rolled_back: out_of_scope (BK-N114).
func (f *Fence) Start(now time.Time) []Report {
	var out []Report
	for _, port := range f.activePorts() {
		if !f.ports[port] {
			out = append(out, f.dropOutOfScope(port))
			continue
		}
		a := f.st.Active[port]
		if !a.Confirmed {
			out = append(out, f.rollback(port, ReasonNotConfirmed))
			continue
		}
		rep := Report{Event: EventStart, Result: ResultOK, Port: port}
		n, err := a.normalized()
		if err == nil {
			rep.Ran, err = f.install(n)
		}
		if err != nil {
			rep.Result, rep.Reason = ResultRefused, ReasonBackend
		}
		out = append(out, rep)
	}
	return append(out, f.egressStart(now)...)
}

// Clear is the local break-glass: it removes the fence's rules on every
// local port, active or not, and on every port that still has a rule in the
// state, even one that left the local ports since (BK-N122, BK-N114).
func (f *Fence) Clear() []Report {
	var out []Report
	ports := make([]uint16, 0, len(f.ports)+len(f.st.Active))
	for p := range f.ports {
		ports = append(ports, p)
	}
	for p := range f.st.Active {
		if !f.ports[p] {
			ports = append(ports, p)
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	for _, p := range ports {
		out = append(out, Report{Event: EventCleared, Result: ResultOK, Reason: ReasonBreakGlass, Port: p, Ran: f.uninstall(p)})
		delete(f.st.Active, p)
	}
	return append(out, f.egressClear()...)
}

// dropOutOfScope removes the fence's own rule on a port that is no longer in
// the local ports and forgets it, so it is never reapplied (BK-N114).
func (f *Fence) dropOutOfScope(port uint16) Report {
	ran := f.uninstall(port)
	delete(f.st.Active, port)
	return Report{Event: EventRolledBack, Result: ResultOK, Reason: ReasonScope, Port: port, Ran: ran}
}

// PolicyReport is sent once at start so the panel shows the accepted keys
// and the quorum the fence reads from its own server (BK-N113, BK-N114).
func (f *Fence) PolicyReport() Report {
	p := &PolicySummary{Host: f.policy.Host, Ports: append([]uint16(nil), f.policy.Ports...), RequiredApply: f.policy.RequiredApply,
		ConfirmSeconds: int(f.policy.ConfirmWindow / time.Second)}
	for id, pub := range f.policy.Operators {
		h := sha256.Sum256(pub)
		p.Operators = append(p.Operators, OperatorKey{ID: id, SHA256: hex.EncodeToString(h[:])})
	}
	sort.Slice(p.Operators, func(i, j int) bool { return p.Operators[i].ID < p.Operators[j].ID })
	p.Egress = f.egressSummary()
	return Report{Event: EventPolicy, Result: ResultOK, Policy: p}
}
