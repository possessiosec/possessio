// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessio/sensor/internal/dnsq"
	"possessio/sensor/internal/outbound"
	"possessio/sensor/internal/strictjson"
)

// The egress capability of host-containment.md §4 (BK-N210..N219). It is
// enabled separately in the local configuration, lives in its own chain or
// table on the output hook, and follows the same discipline as the inbound
// rules: signed commands, simulation first, confirm, rollback by health,
// local clear.

// Postures of the egress policy (§4).
const (
	PostureNormal   = "normal"
	PostureParanoia = "paranoia"
)

// Limits (BK-N212, BK-N214).
const (
	MaxEgressDests  = 512
	MaxAddrsPerName = 256
	NameTTLMin      = 60 * time.Second
	NameTTLMax      = time.Hour
	MaxReason       = 256
	// ObservedWindow: simulation lists what the last 24 h would have blocked
	// (BK-N215).
	ObservedWindow = 24 * time.Hour
)

// Events and reasons of the egress capability.
const (
	CapabilityEgress = "egress"

	EventEgressNames = "egress_names_refreshed"

	ReasonEstablishedBlocked = "established_destination_blocked"
	ReasonReasonRequired     = "reason_required"
	ReasonEgressOff          = "egress_not_enabled"
)

// EgressDest is one destination of the signed set (BK-N203). Internet
// destinations come by name, internal ones by address.
type EgressDest struct {
	Name  string `json:"name,omitempty"`
	Addr  string `json:"addr,omitempty"`
	Port  uint16 `json:"port"`
	Proto string `json:"proto"`
	State string `json:"state"` // learned | established
}

// EgressRule is the signed egress policy of one host.
type EgressRule struct {
	Posture string       `json:"posture"`
	Dests   []EgressDest `json:"dests"`
	// Reason is required whenever the rule loosens an active one (BK-N218).
	Reason string `json:"reason,omitempty"`
}

// Fixed is a destination the local configuration always allows: the
// control plane, the collector, the health URL (BK-N213). Port 0 means
// every port and is only possible here, never from a command.
type Fixed struct {
	Name  string
	Addr  netip.Addr
	Port  uint16
	Proto string
	Why   string
}

// LookupFunc resolves one name only through the configured resolvers and
// returns the addresses and the lifetime of the answer (BK-N212).
type LookupFunc func(name string) ([]netip.Addr, time.Duration, error)

// EgressPolicy is the local, root-owned part of the capability.
type EgressPolicy struct {
	Backend        EgressBackend
	Resolvers      []netip.Addr
	TimeServers    []netip.Addr
	Fixed          []Fixed
	Metadata       []netip.Prefix // nil means outbound.MetadataDefault
	AllowMetadata  bool           // the host needs the metadata service (normal posture only)
	RequiredLoosen int            // signatures to loosen while in paranoia; default 2
	Lookup         LookupFunc
}

// Resolved is the address set of one name with its expiry (BK-N212).
type Resolved struct {
	Addrs   []string  `json:"addrs"`
	Expires time.Time `json:"expires"`
	Error   string    `json:"error,omitempty"`
}

// EgressActive is the egress policy the fence installed.
type EgressActive struct {
	Rule      EgressRule          `json:"rule"`
	Names     map[string]Resolved `json:"names,omitempty"`
	AppliedAt time.Time           `json:"applied_at"`
	ConfirmBy time.Time           `json:"confirm_by"`
	Confirmed bool                `json:"confirmed"`
	Previous  *EgressActive       `json:"previous,omitempty"`
}

// EgressWouldBlock is one observed destination the plan would block.
type EgressWouldBlock struct {
	Dst      string   `json:"dst"`
	Port     uint16   `json:"port"`
	Proto    string   `json:"proto"`
	Kind     string   `json:"kind"`
	Exes     []string `json:"exes,omitempty"`
	Samples  int64    `json:"samples"`
	LastSeen string   `json:"last_seen"`
}

// EgressPlan is what an egress simulation would do (BK-N215).
type EgressPlan struct {
	Backend            string              `json:"backend"`
	Posture            string              `json:"posture"`
	Commands           [][]string          `json:"commands"`
	Allow              []string            `json:"allow"`
	Names              map[string][]string `json:"names,omitempty"`
	Unresolved         []string            `json:"unresolved,omitempty"`
	WouldBlock         []EgressWouldBlock  `json:"would_block"`
	EstablishedBlocked []string            `json:"established_blocked,omitempty"`
	ObservedSince      string              `json:"observed_since,omitempty"`
	IPv6Unfiltered     bool                `json:"ipv6_unfiltered,omitempty"`
}

// egressEntry is one allow line after compilation: prefix, port (0 = any,
// local configuration only), protocol ("" = any) and where it came from.
type egressEntry struct {
	Prefix netip.Prefix
	Port   uint16
	Proto  string
	Origin string
}

func (e egressEntry) String() string {
	p := e.Proto
	if p == "" {
		p = "any"
	}
	port := "*"
	if e.Port != 0 {
		port = strconv.Itoa(int(e.Port))
	}
	return p + " " + e.Prefix.String() + " port " + port + " (" + e.Origin + ")"
}

func (e egressEntry) match(a netip.Addr, port uint16, proto string) bool {
	return e.Prefix.Contains(a) && (e.Port == 0 || e.Port == port) && (e.Proto == "" || e.Proto == proto)
}

// egressCompiled is the policy the backends render, in the order the
// firewall evaluates it: loopback and replies, fixed, metadata, foreign
// resolvers, allowed, internal never seen, the rest.
type egressCompiled struct {
	Posture      string
	Fixed        []egressEntry
	Resolvers    []netip.Addr
	Metadata     []netip.Prefix // blocked
	Allow        []egressEntry
	Internal     []netip.Prefix
	InternalOpen bool // normal: unseen internal allowed with the alarm egress.new_internal
	Names        map[string]Resolved
}

// Verdicts of decide; the block kinds are the log kinds of the sensor.
const (
	verdictAllow       = "allow"
	verdictAllowNewInt = "allow_new_internal"
)

func (c egressCompiled) decide(a netip.Addr, port uint16, proto string) string {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() {
		return verdictAllow
	}
	for _, e := range c.Fixed {
		if e.match(a, port, proto) {
			return verdictAllow
		}
	}
	for _, m := range c.Metadata {
		if m.Contains(a) {
			return outbound.KindMetadata
		}
	}
	if outbound.IsDNSPort(port) {
		return outbound.KindDNS
	}
	for _, e := range c.Allow {
		if e.match(a, port, proto) {
			return verdictAllow
		}
	}
	for _, p := range c.Internal {
		if p.Contains(a) {
			if c.InternalOpen {
				return verdictAllowNewInt
			}
			return outbound.KindNewInternal
		}
	}
	return outbound.KindBlock
}

func blocks(v string) bool { return v != verdictAllow && v != verdictAllowNewInt }

// normalizeEgress checks a signed egress rule and puts it in canonical form.
func normalizeEgress(r EgressRule, metadata []netip.Prefix) (EgressRule, error) {
	if r.Posture != PostureNormal && r.Posture != PostureParanoia {
		return EgressRule{}, errors.New("posture must be normal or paranoia")
	}
	if len(r.Reason) > MaxReason || strings.ContainsAny(r.Reason, "\x00\r\n") {
		return EgressRule{}, errors.New("bad reason")
	}
	if len(r.Dests) > MaxEgressDests {
		return EgressRule{}, errors.New("at most 512 destinations")
	}
	type k struct {
		target string
		port   uint16
		proto  string
	}
	m := map[k]EgressDest{}
	for _, d := range r.Dests {
		if d.Proto != "tcp" && d.Proto != "udp" {
			return EgressRule{}, errors.New("only tcp or udp")
		}
		if d.Port == 0 || outbound.IsDNSPort(d.Port) {
			return EgressRule{}, errors.New("port 0 and name lookups are not destinations (resolvers are local)")
		}
		if d.State != outbound.StateLearned && d.State != outbound.StateEstablished {
			return EgressRule{}, errors.New("state must be learned or established")
		}
		var target string
		switch {
		case d.Name != "" && d.Addr == "":
			n := strings.TrimSuffix(strings.ToLower(d.Name), ".")
			if !dnsq.ValidName(n) {
				return EgressRule{}, errors.New("bad name")
			}
			d.Name, target = n, "name:"+n
		case d.Addr != "" && d.Name == "":
			p, err := parsePrefix(d.Addr)
			if err != nil {
				return EgressRule{}, err
			}
			// Internet destinations are learned by name (BK-N203); metadata is
			// never a destination (§4).
			if outbound.Classify(p.Addr(), metadata) != outbound.ClassInternal || outbound.Classify(lastAddr(p), metadata) != outbound.ClassInternal {
				return EgressRule{}, errors.New("addresses only for internal destinations; internet by name")
			}
			if (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 64) {
				return EgressRule{}, errors.New("internal prefix wider than /24 or /64")
			}
			d.Addr, target = p.String(), "addr:"+p.String()
		default:
			return EgressRule{}, errors.New("exactly one of name or addr")
		}
		key := k{target, d.Port, d.Proto}
		if prev, ok := m[key]; ok && prev.State == outbound.StateEstablished {
			continue
		}
		m[key] = d
	}
	out := EgressRule{Posture: r.Posture, Reason: r.Reason, Dests: make([]EgressDest, 0, len(m))}
	for _, d := range m {
		out.Dests = append(out.Dests, d)
	}
	sort.Slice(out.Dests, func(i, j int) bool { return destKey(out.Dests[i]) < destKey(out.Dests[j]) })
	return out, nil
}

func destKey(d EgressDest) string {
	return d.Proto + "|" + d.Name + d.Addr + "|" + strconv.Itoa(int(d.Port))
}

func parsePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		pp, err := netip.ParsePrefix(s)
		if err != nil {
			return p, errors.New("bad prefix")
		}
		p = pp
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, errors.New("bad address")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return p, errors.New("mapped or zoned address")
	}
	return p.Masked(), nil
}

// egressKey identifies a rule for plan matching and confirm, ignoring the reason.
func egressKey(r EgressRule) string {
	r.Reason = ""
	b, _ := strictjson.Marshal(r)
	return string(b)
}

// allowedSet is what a rule lets out, by destination, under its posture.
func allowedSet(r EgressRule) map[string]bool {
	out := map[string]bool{}
	for _, d := range r.Dests {
		if r.Posture == PostureParanoia && d.State != outbound.StateEstablished {
			continue
		}
		out[destKey(d)] = true
	}
	return out
}

// loosens says whether next lets out something prev did not (BK-N218).
func loosens(prev *EgressRule, next EgressRule) bool {
	if prev == nil {
		return false // the first set: a signature, as any apply (BK-N205)
	}
	if prev.Posture == PostureParanoia && next.Posture == PostureNormal {
		return true
	}
	old := allowedSet(*prev)
	for k := range allowedSet(next) {
		if !old[k] {
			return true
		}
	}
	return false
}

func (f *Fence) egressMeta() []netip.Prefix {
	if f.policy.Egress != nil && f.policy.Egress.Metadata != nil {
		return f.policy.Egress.Metadata
	}
	return outbound.MetadataDefault
}

// egressBase is the confirmed egress rule under the active one.
func (f *Fence) egressBase() *EgressActive {
	a := f.st.Egress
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

// egressNeed is how many signatures an egress command needs: apply as any
// apply; loosening or removing while in paranoia, two (BK-N218).
func (f *Fence) egressNeed(c Command) int {
	need := 1
	if c.Action == ActionApply {
		need = f.policy.RequiredApply
	}
	ep := f.policy.Egress
	if ep == nil {
		return need
	}
	base := f.egressBase()
	paranoid := base != nil && base.Rule.Posture == PostureParanoia
	switch c.Action {
	case ActionApply:
		n, err := normalizeEgress(*c.Egress, f.egressMeta())
		if err != nil {
			return need
		}
		var prev *EgressRule
		if base != nil {
			prev = &base.Rule
		}
		if loosens(prev, n) && (paranoid || n.Posture == PostureParanoia) && ep.RequiredLoosen > need {
			need = ep.RequiredLoosen
		}
	case ActionRemove:
		if paranoid && ep.RequiredLoosen > need {
			need = ep.RequiredLoosen
		}
	}
	return need
}

// compile resolves names (BK-N212) and builds what the backend renders.
// names, when not nil, are reused (an apply installs what was simulated).
func (f *Fence) compile(r EgressRule, names map[string]Resolved, now time.Time) egressCompiled {
	ep := f.policy.Egress
	c := egressCompiled{Posture: r.Posture, Resolvers: append([]netip.Addr(nil), ep.Resolvers...), Names: map[string]Resolved{}}
	for _, fx := range ep.Fixed {
		if fx.Addr.IsValid() {
			c.Fixed = append(c.Fixed, egressEntry{netip.PrefixFrom(fx.Addr, fx.Addr.BitLen()), fx.Port, fx.Proto, "fixed: " + fx.Why})
		}
	}
	for _, a := range ep.Resolvers {
		p := netip.PrefixFrom(a, a.BitLen())
		c.Fixed = append(c.Fixed, egressEntry{p, 53, "udp", "resolver"}, egressEntry{p, 53, "tcp", "resolver"}, egressEntry{p, 853, "tcp", "resolver"})
	}
	for _, a := range ep.TimeServers {
		c.Fixed = append(c.Fixed, egressEntry{netip.PrefixFrom(a, a.BitLen()), 123, "udp", "time server"})
	}
	meta := f.egressMeta()
	if ep.AllowMetadata && r.Posture == PostureNormal {
		for _, m := range meta {
			c.Fixed = append(c.Fixed, egressEntry{m, 0, "", "metadata declared by the operator"})
		}
	} else {
		c.Metadata = append(c.Metadata, meta...)
	}
	c.Internal = append(c.Internal, outbound.Internal...)
	c.InternalOpen = r.Posture == PostureNormal
	for _, d := range r.Dests {
		if r.Posture == PostureParanoia && d.State != outbound.StateEstablished {
			continue
		}
		if d.Addr != "" {
			p, _ := parsePrefix(d.Addr)
			c.Allow = append(c.Allow, egressEntry{p, d.Port, d.Proto, d.State})
			continue
		}
		res, ok := names[d.Name]
		if !ok {
			res, ok = c.Names[d.Name]
		}
		if !ok {
			res = f.resolve(d.Name, nil, now)
		}
		c.Names[d.Name] = res
		for _, s := range res.Addrs {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			c.Allow = append(c.Allow, egressEntry{netip.PrefixFrom(a, a.BitLen()), d.Port, d.Proto, d.State + ": " + d.Name})
		}
	}
	return c
}

// resolve asks the configured resolvers for one name. Addresses that are
// loopback, unspecified or metadata are dropped: a name never opens them.
// On failure the previous set, if any, is kept for one more minimum TTL.
func (f *Fence) resolve(name string, prev *Resolved, now time.Time) Resolved {
	ep := f.policy.Egress
	var addrs []netip.Addr
	var ttl time.Duration
	var err error
	if ep.Lookup == nil {
		err = errors.New("no resolver")
	} else {
		addrs, ttl, err = ep.Lookup(name)
	}
	if err != nil {
		if prev != nil && len(prev.Addrs) > 0 {
			p := *prev
			p.Expires, p.Error = now.Add(NameTTLMin), "kept after: "+err.Error()
			return p
		}
		return Resolved{Expires: now.Add(NameTTLMin), Error: err.Error(), Addrs: []string{}}
	}
	if ttl < NameTTLMin {
		ttl = NameTTLMin
	}
	if ttl > NameTTLMax {
		ttl = NameTTLMax
	}
	seen := map[netip.Addr]bool{}
	out := Resolved{Expires: now.Add(ttl), Addrs: []string{}}
	meta := f.egressMeta()
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		cl := outbound.Classify(a, meta)
		if cl == outbound.ClassLoopback || cl == outbound.ClassMetadata || seen[a] || len(seen) >= MaxAddrsPerName {
			continue
		}
		seen[a] = true
		out.Addrs = append(out.Addrs, a.String())
	}
	sort.Strings(out.Addrs)
	return out
}

func (f *Fence) egressPlan(r EgressRule, c egressCompiled, now time.Time) EgressPlan {
	b := f.policy.Egress.Backend
	p := EgressPlan{Backend: b.Name(), Posture: r.Posture, Commands: argvs(b.InstallSteps(c)), WouldBlock: []EgressWouldBlock{},
		Names: map[string][]string{}, IPv6Unfiltered: !b.FiltersIPv6()}
	for _, e := range c.Fixed {
		p.Allow = append(p.Allow, e.String())
	}
	for _, e := range c.Allow {
		p.Allow = append(p.Allow, e.String())
	}
	for n, res := range c.Names {
		p.Names[n] = res.Addrs
		if len(res.Addrs) == 0 {
			p.Unresolved = append(p.Unresolved, n)
		}
	}
	sort.Strings(p.Unresolved)
	// The signed set: an established destination the policy would block.
	for _, d := range r.Dests {
		if d.State != outbound.StateEstablished {
			continue
		}
		if d.Name != "" && len(c.Names[d.Name].Addrs) == 0 {
			p.EstablishedBlocked = append(p.EstablishedBlocked, d.Name+":"+strconv.Itoa(int(d.Port))+" (no address from the resolvers)")
		}
	}
	// What the fence itself saw: the last 24 h by executable, and anything it
	// rates established (BK-N202) that the policy would block (NT-91).
	f.sampleEgress(now)
	learn := outbound.NewLearner(f.st.EgressSeen, f.egressMeta(), f.policy.Egress.Resolvers)
	prop := learn.Proposal(now)
	if !f.st.EgressSeen.Started.IsZero() {
		p.ObservedSince = f.st.EgressSeen.Started.UTC().Format(time.RFC3339)
	}
	for _, d := range append(prop.Dests, prop.Review...) {
		a, err := netip.ParseAddr(d.Addr)
		if err != nil {
			continue
		}
		v := c.decide(a, d.Port, d.Proto)
		if !blocks(v) {
			continue
		}
		if now.Sub(d.LastSeen) <= ObservedWindow {
			p.WouldBlock = append(p.WouldBlock, EgressWouldBlock{Dst: d.Addr, Port: d.Port, Proto: d.Proto, Kind: v,
				Exes: d.Exes, Samples: d.Samples, LastSeen: d.LastSeen.UTC().Format(time.RFC3339)})
		}
		if d.State == outbound.StateEstablished {
			p.EstablishedBlocked = append(p.EstablishedBlocked, d.Proto+" "+netip.AddrPortFrom(a, d.Port).String()+" (established in the fence's own observation)")
		}
	}
	sort.Strings(p.EstablishedBlocked)
	sort.Slice(p.WouldBlock, func(i, j int) bool {
		if p.WouldBlock[i].Samples != p.WouldBlock[j].Samples {
			return p.WouldBlock[i].Samples > p.WouldBlock[j].Samples
		}
		return p.WouldBlock[i].Dst < p.WouldBlock[j].Dst
	})
	return p
}

func argvs(steps []Step) [][]string {
	out := make([][]string, len(steps))
	for i, s := range steps {
		out[i] = s.Argv
	}
	return out
}

func hashEgressPlan(p EgressPlan) string {
	b, _ := strictjson.Marshal(p)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type egressSim struct {
	key     string
	at      time.Time
	backend string
	names   map[string]Resolved
	refusal bool
}

// sampleEgress feeds the fence's own observation of outbound connections:
// root reads the owner of each socket (BK-N200, BK-N215).
func (f *Fence) sampleEgress(now time.Time) {
	if f.policy.Egress == nil || f.Conns == nil || f.Listen == nil {
		return
	}
	listen, err := f.Listen()
	if err != nil {
		return
	}
	conns := f.Conns()
	var owners map[uint64]string
	if f.Owners != nil {
		want := map[uint64]bool{}
		for _, c := range conns {
			if c.Inode != 0 && !listen[c.Local.Port()] {
				want[c.Inode] = true
			}
		}
		owners = f.Owners(want)
	}
	l := outbound.NewLearner(f.st.EgressSeen, f.egressMeta(), f.policy.Egress.Resolvers)
	l.Observe(outbound.FromConns(conns, listen, owners), now)
	f.st.EgressSeen = l.State()
}

func (f *Fence) handleEgress(c Command, rep Report, now time.Time) (Report, error) {
	rep.Capability = CapabilityEgress
	ep := f.policy.Egress
	if ep == nil {
		return refused(rep, ReasonEgressOff)
	}
	if c.Rule.Port != 0 || c.Rule.Proto != "" || len(c.Rule.Allow) != 0 {
		return refused(rep, ReasonMalformed)
	}
	var n EgressRule
	if c.Action != ActionRemove {
		nn, err := normalizeEgress(*c.Egress, f.egressMeta())
		if err != nil {
			return refused(rep, ReasonScope)
		}
		n = nn
	}
	switch c.Action {
	case ActionSimulate:
		comp := f.compile(n, nil, now)
		p := f.egressPlan(n, comp, now)
		h := hashEgressPlan(p)
		f.egressSims[h] = egressSim{key: egressKey(n), at: now, backend: p.Backend, names: comp.Names, refusal: len(p.EstablishedBlocked) > 0}
		f.pruneEgressSims(now)
		rep.Result, rep.EgressPlan, rep.PlanHash = ResultOK, &p, h
		return rep, nil
	case ActionApply:
		s, ok := f.egressSims[c.PlanHash]
		if !ok || s.key != egressKey(n) || now.Sub(s.at) > PlanMaxAge || s.backend != ep.Backend.Name() {
			return refused(rep, ReasonNoPlan)
		}
		rep.PlanHash = c.PlanHash
		if s.refusal {
			return refused(rep, ReasonEstablishedBlocked)
		}
		base := f.egressBase()
		var prev *EgressRule
		if base != nil {
			prev = &base.Rule
		}
		if loosens(prev, n) && strings.TrimSpace(n.Reason) == "" {
			return refused(rep, ReasonReasonRequired)
		}
		comp := f.compile(n, s.names, now)
		ran, err := f.egressInstall(comp)
		rep.Ran = ran
		if err != nil {
			rep.Ran = append(rep.Ran, f.egressRestore(base)...)
			return refused(rep, ReasonBackend)
		}
		delete(f.egressSims, c.PlanHash)
		f.st.Egress = &EgressActive{Rule: n, Names: comp.Names, AppliedAt: now, ConfirmBy: now.Add(f.policy.ConfirmWindow), Previous: base}
		rep.Result = ResultOK
		return rep, nil
	case ActionConfirm:
		a := f.st.Egress
		if a == nil || egressKey(a.Rule) != egressKey(n) {
			return refused(rep, ReasonNotActive)
		}
		if a.Confirmed {
			rep.Result = ResultOK
			return rep, nil
		}
		if now.After(a.ConfirmBy) {
			rr := f.egressRollback(ReasonConfirmClosed)
			rep.Ran = rr.Ran
			return refused(rep, ReasonConfirmClosed)
		}
		a.Confirmed, a.Previous = true, nil
		f.fails = 0
		rep.Result = ResultOK
		return rep, nil
	default: // remove
		rep.Ran = f.egressUninstall()
		f.st.Egress = nil
		rep.Result = ResultOK
		return rep, nil
	}
}

func (f *Fence) pruneEgressSims(now time.Time) {
	for h, s := range f.egressSims {
		if now.Sub(s.at) > PlanMaxAge {
			delete(f.egressSims, h)
		}
	}
	for len(f.egressSims) > maxSimulations {
		var oldest string
		var ot time.Time
		for h, s := range f.egressSims {
			if oldest == "" || s.at.Before(ot) {
				oldest, ot = h, s.at
			}
		}
		delete(f.egressSims, oldest)
	}
}

func (f *Fence) runSteps(steps []Step) ([]Ran, error) {
	var ran []Ran
	for _, s := range steps {
		r, _, err := f.exec(s.Argv)
		ran = append(ran, r)
		if err != nil && !s.MayFail {
			return ran, err
		}
	}
	return ran, nil
}

func (f *Fence) egressInstall(c egressCompiled) ([]Ran, error) {
	return f.runSteps(f.policy.Egress.Backend.InstallSteps(c))
}

func (f *Fence) egressUninstall() []Ran {
	if f.policy.Egress == nil {
		return nil
	}
	ran, _ := f.runSteps(f.policy.Egress.Backend.RemoveSteps())
	return ran
}

func (f *Fence) egressPresent() (bool, []Ran) {
	var ran []Ran
	for _, ch := range f.policy.Egress.Backend.CheckSteps() {
		r, out, err := f.exec(ch.Argv)
		ran = append(ran, r)
		found := ch.Marker == "" || hasLineEnding(string(out), ch.Marker) || (ch.Anywhere && strings.Contains(string(out), ch.Marker))
		if err != nil || !found {
			return false, ran
		}
	}
	return true, ran
}

// egressRestore removes the provisional policy and reinstalls prev, if any.
func (f *Fence) egressRestore(prev *EgressActive) []Ran {
	if prev == nil {
		ran := f.egressUninstall()
		f.st.Egress = nil
		return ran
	}
	p := *prev
	p.Previous = nil
	comp := f.compile(p.Rule, p.Names, time.Time{})
	if ran, err := f.egressInstall(comp); err == nil {
		f.st.Egress = &p
		return ran
	}
	ran := f.egressUninstall()
	f.st.Egress = nil
	return ran
}

func (f *Fence) egressRollback(reason string) Report {
	var prev *EgressActive
	if a := f.st.Egress; a != nil && reason != ReasonHealth && !a.Confirmed {
		prev = a.Previous
	}
	return Report{Event: EventRolledBack, Result: ResultOK, Reason: reason, Capability: CapabilityEgress, Ran: f.egressRestore(prev)}
}

// egressTick runs the egress timers; healthy is evaluated lazily, once per
// Tick, shared with the inbound rules (BK-N216).
func (f *Fence) egressTick(now time.Time, healthy func() bool) []Report {
	if f.policy.Egress == nil {
		return nil
	}
	f.sampleEgress(now)
	a := f.st.Egress
	if a == nil {
		return nil
	}
	if !a.Confirmed {
		if now.After(a.ConfirmBy) {
			return []Report{f.egressRollback(ReasonNotConfirmed)}
		}
		return f.refreshNames(now)
	}
	if !healthy() {
		if f.fails >= HealthFailures {
			return []Report{f.egressRollback(ReasonHealth)}
		}
		return nil
	}
	if out := f.refreshNames(now); len(out) > 0 {
		return out
	}
	ok, ran := f.egressPresent()
	if ok {
		return nil
	}
	rep := Report{Event: EventDriftReapplied, Result: ResultOK, Capability: CapabilityEgress, Ran: ran}
	r2, err := f.egressInstall(f.compile(a.Rule, a.Names, now))
	rep.Ran = append(rep.Ran, r2...)
	if err != nil {
		rep.Result, rep.Reason = ResultRefused, ReasonBackend
	}
	return []Report{rep}
}

// refreshNames re-resolves names whose answer expired and reinstalls when
// an address set changed (BK-N212, NT-93).
func (f *Fence) refreshNames(now time.Time) []Report {
	a := f.st.Egress
	changed := false
	names := map[string]Resolved{}
	for n, r := range a.Names {
		if now.Before(r.Expires) {
			names[n] = r
			continue
		}
		prev := r
		nr := f.resolve(n, &prev, now)
		if strings.Join(nr.Addrs, ",") != strings.Join(r.Addrs, ",") {
			changed = true
		}
		names[n] = nr
	}
	a.Names = names
	if !changed {
		return nil
	}
	rep := Report{Event: EventEgressNames, Result: ResultOK, Capability: CapabilityEgress}
	ran, err := f.egressInstall(f.compile(a.Rule, a.Names, now))
	rep.Ran = ran
	if err != nil {
		rep.Result, rep.Reason = ResultRefused, ReasonBackend
	}
	return []Report{rep}
}

// egressStart reinstalls a confirmed policy after a restart; a provisional
// one never outlives the process that timed it (BK-N120).
func (f *Fence) egressStart(now time.Time) []Report {
	a := f.st.Egress
	if a == nil {
		return nil
	}
	if f.policy.Egress == nil {
		// The capability was turned off locally: drop what the state remembers.
		f.st.Egress = nil
		return []Report{{Event: EventRolledBack, Result: ResultOK, Reason: ReasonEgressOff, Capability: CapabilityEgress}}
	}
	if !a.Confirmed {
		return []Report{f.egressRollback(ReasonNotConfirmed)}
	}
	rep := Report{Event: EventStart, Result: ResultOK, Capability: CapabilityEgress}
	var err error
	rep.Ran, err = f.egressInstall(f.compile(a.Rule, a.Names, now))
	if err != nil {
		rep.Result, rep.Reason = ResultRefused, ReasonBackend
	}
	return []Report{rep}
}

// egressClear is the local break-glass for egress (BK-N122 applied to §4).
func (f *Fence) egressClear() []Report {
	if f.policy.Egress == nil {
		return nil
	}
	r := Report{Event: EventCleared, Result: ResultOK, Reason: ReasonBreakGlass, Capability: CapabilityEgress, Ran: f.egressUninstall()}
	f.st.Egress = nil
	return []Report{r}
}

// EgressSummary is what the panel learns about the local egress policy.
type EgressSummary struct {
	Backend        string   `json:"backend"`
	Resolvers      []string `json:"resolvers"`
	TimeServers    []string `json:"time_servers,omitempty"`
	Fixed          []string `json:"fixed"`
	AllowMetadata  bool     `json:"allow_metadata"`
	RequiredLoosen int      `json:"required_loosen"`
	IPv6Filtered   bool     `json:"ipv6_filtered"`
}

func (f *Fence) egressSummary() *EgressSummary {
	ep := f.policy.Egress
	if ep == nil {
		return nil
	}
	s := &EgressSummary{Backend: ep.Backend.Name(), AllowMetadata: ep.AllowMetadata, RequiredLoosen: ep.RequiredLoosen,
		IPv6Filtered: ep.Backend.FiltersIPv6(), Resolvers: []string{}, Fixed: []string{}}
	for _, a := range ep.Resolvers {
		s.Resolvers = append(s.Resolvers, a.String())
	}
	for _, a := range ep.TimeServers {
		s.TimeServers = append(s.TimeServers, a.String())
	}
	for _, fx := range ep.Fixed {
		t := fx.Name
		if fx.Addr.IsValid() {
			t = fx.Addr.String()
		}
		s.Fixed = append(s.Fixed, fx.Why+" "+t+":"+strconv.Itoa(int(fx.Port)))
	}
	return s
}

// MaxSigsLoosen bounds required_loosen to the signatures a wire may carry.
const MaxSigsLoosen = 8

func copyEgress(a *EgressActive) *EgressActive {
	if a == nil {
		return nil
	}
	c := *a
	c.Rule.Dests = append([]EgressDest(nil), a.Rule.Dests...)
	c.Names = map[string]Resolved{}
	for k, v := range a.Names {
		v.Addrs = append([]string(nil), v.Addrs...)
		c.Names[k] = v
	}
	c.Previous = copyEgress(a.Previous)
	return &c
}

func copySeen(s outbound.State) outbound.State {
	out := outbound.State{Started: s.Started, AlarmUntil: s.AlarmUntil, Dropped: s.Dropped,
		Dests: map[string]*outbound.Dest{}, Review: map[string]*outbound.Dest{}}
	for _, p := range []struct{ from, to map[string]*outbound.Dest }{{s.Dests, out.Dests}, {s.Review, out.Review}} {
		for k, v := range p.from {
			d := *v
			d.Exes = append([]string(nil), v.Exes...)
			p.to[k] = &d
		}
	}
	return out
}
