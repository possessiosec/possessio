// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/netconn"
	"possessio/sensor/internal/outbound"
)

// egressRunner keeps the state of the egress chain like a firewall would.
type egressRunner struct {
	runs    [][]string
	present bool
	fail    string
}

func (r *egressRunner) Run(argv []string) ([]byte, error) {
	r.runs = append(r.runs, argv)
	j := strings.Join(argv, " ")
	if r.fail != "" && strings.Contains(j, r.fail) {
		return nil, errors.New("exit 1")
	}
	switch {
	case strings.Contains(j, "-E "+egressChainNew+" "+EgressChain):
		r.present = true
	case strings.HasSuffix(j, "-D OUTPUT -j "+EgressChain):
		if !r.present {
			return nil, errors.New("absent")
		}
	case strings.HasSuffix(j, "-X "+EgressChain):
		r.present = false
	case strings.HasSuffix(j, "-S OUTPUT"):
		if r.present {
			return []byte("-P OUTPUT ACCEPT\n-A OUTPUT -j " + EgressChain + "\n"), nil
		}
		return []byte("-P OUTPUT ACCEPT\n"), nil
	case strings.HasSuffix(j, "-S "+EgressChain):
		if r.present {
			return []byte("-N " + EgressChain + "\n-A " + EgressChain + " -j DROP\n"), nil
		}
		return nil, errors.New("no chain")
	}
	return nil, nil
}

type eenv struct {
	f       *Fence
	run     *egressRunner
	a, b    op
	seq     uint64
	now     time.Time
	health  bool
	conns   []netconn.Conn
	lookups map[string][]netip.Addr
	lookErr error
	ttl     time.Duration
}

func esetup(t *testing.T, mut func(*EgressPolicy)) *eenv {
	t.Helper()
	e := &eenv{run: &egressRunner{}, a: newOp("ana"), b: newOp("bruno"), now: t0, health: true, ttl: 300 * time.Second,
		lookups: map[string][]netip.Addr{"relay.example.com": {netip.MustParseAddr("198.51.100.25")}}}
	ep := &EgressPolicy{
		Backend:   IPTablesEgress{IPTables: "/sbin/iptables", IP6Tables: "/sbin/ip6tables"},
		Resolvers: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		Fixed:     []Fixed{{Addr: netip.MustParseAddr("192.0.2.10"), Port: 443, Proto: "tcp", Why: "control plane"}},
		Lookup: func(n string) ([]netip.Addr, time.Duration, error) {
			if e.lookErr != nil {
				return nil, 0, e.lookErr
			}
			return e.lookups[n], e.ttl, nil
		},
	}
	if mut != nil {
		mut(ep)
	}
	pol := Policy{Host: "web-01", Operators: map[string]ed25519.PublicKey{"ana": e.a.pub, "bruno": e.b.pub}, Egress: ep}
	f, err := New(pol, IPTables{IPTables: "/sbin/iptables"}, e.run, State{})
	if err != nil {
		t.Fatal(err)
	}
	f.Conns = func() []netconn.Conn { return e.conns }
	f.Listen = func() (map[uint16]bool, error) { return map[uint16]bool{80: true}, nil }
	f.Owners = func(map[uint64]bool) map[uint64]string {
		return map[uint64]string{9: "/tmp/.x/beacon", 7: "/usr/sbin/php-fpm"}
	}
	f.Health = func() bool { return e.health }
	e.f = f
	return e
}

var dbRule = EgressRule{Posture: PostureNormal, Dests: []EgressDest{
	{Addr: "10.0.3.7", Port: 5432, Proto: "tcp", State: outbound.StateEstablished},
	{Name: "relay.example.com", Port: 587, Proto: "tcp", State: outbound.StateLearned},
}}

func (e *eenv) cmd(action string, r *EgressRule, plan string, signers ...op) []byte {
	e.seq++
	c := Command{V: 1, ID: fmt.Sprintf("eg-%d", e.seq), Host: "web-01", Seq: e.seq,
		IssuedAt: e.now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: e.now.Add(10 * time.Minute).Format(time.RFC3339),
		Action: action, Egress: r, PlanHash: plan}
	if r == nil {
		c.Egress = &EgressRule{}
	}
	w, err := Sign(c, nil, signers[0].id, signers[0].priv)
	if err != nil {
		panic(err)
	}
	for _, s := range signers[1:] {
		w, _ = AddSignature(w, s.id, s.priv)
	}
	return w
}

func (e *eenv) do(t *testing.T, action string, r *EgressRule, plan string, signers ...op) Report {
	t.Helper()
	rep, _ := e.f.Handle(e.cmd(action, r, plan, signers...), e.now)
	return rep
}

// apply simulates, applies and confirms r with the given signers.
func (e *eenv) apply(t *testing.T, r EgressRule, signers ...op) Report {
	t.Helper()
	sim := e.do(t, ActionSimulate, &r, "", e.a)
	if sim.Result != ResultOK {
		t.Fatalf("simulate: %+v", sim)
	}
	rep := e.do(t, ActionApply, &r, sim.PlanHash, signers...)
	if rep.Result == ResultOK {
		if c := e.do(t, ActionConfirm, &r, "", e.a); c.Result != ResultOK {
			t.Fatalf("confirm: %+v", c)
		}
	}
	return rep
}

func TestNormalizeEgress(t *testing.T) {
	bad := map[string]EgressDest{
		"internet by address": {Addr: "203.0.113.9", Port: 443, Proto: "tcp", State: "learned"},
		"metadata":            {Addr: "169.254.169.254", Port: 80, Proto: "tcp", State: "learned"},
		"wide prefix":         {Addr: "10.0.0.0/8", Port: 80, Proto: "tcp", State: "learned"},
		"dns as destination":  {Addr: "10.0.0.9", Port: 53, Proto: "udp", State: "learned"},
		"port zero":           {Addr: "10.0.0.9", Port: 0, Proto: "tcp", State: "learned"},
		"bad name":            {Name: "*.example.com", Port: 443, Proto: "tcp", State: "learned"},
		"both":                {Name: "a.example.com", Addr: "10.0.0.9", Port: 443, Proto: "tcp", State: "learned"},
		"icmp":                {Addr: "10.0.0.9", Port: 1, Proto: "icmp", State: "learned"},
		"state":               {Addr: "10.0.0.9", Port: 1, Proto: "tcp", State: "candidate"},
		"loopback":            {Addr: "127.0.0.1", Port: 1, Proto: "tcp", State: "learned"},
	}
	for name, d := range bad {
		if _, err := normalizeEgress(EgressRule{Posture: PostureNormal, Dests: []EgressDest{d}}, nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := normalizeEgress(EgressRule{Posture: "open"}, nil); err == nil {
		t.Fatal("unknown posture")
	}
	n, err := normalizeEgress(EgressRule{Posture: PostureParanoia, Dests: []EgressDest{
		{Name: "Relay.Example.com.", Port: 587, Proto: "tcp", State: "learned"},
		{Name: "relay.example.com", Port: 587, Proto: "tcp", State: "established"},
		{Addr: "10.0.3.7", Port: 5432, Proto: "tcp", State: "learned"},
	}}, nil)
	if err != nil || len(n.Dests) != 2 || n.Dests[1].Name != "relay.example.com" || n.Dests[1].State != "established" {
		t.Fatalf("%v %+v", err, n)
	}
	var many []EgressDest
	for i := 0; i < MaxEgressDests+1; i++ {
		many = append(many, EgressDest{Addr: fmt.Sprintf("10.0.%d.%d", i/256, i%256), Port: 80, Proto: "tcp", State: "learned"})
	}
	if _, err := normalizeEgress(EgressRule{Posture: PostureNormal, Dests: many}, nil); err == nil {
		t.Fatal("at most 512 destinations (BK-N214)")
	}
}

// TestDecideFollowsThePolicyTable: the table of §4, in the firewall's order.
func TestDecideFollowsThePolicyTable(t *testing.T) {
	e := esetup(t, nil)
	cases := []struct {
		posture string
		dst     string
		port    uint16
		proto   string
		want    string
	}{
		{PostureNormal, "10.0.3.7", 5432, "tcp", verdictAllow},                        // established
		{PostureNormal, "198.51.100.25", 587, "tcp", verdictAllow},                    // learned, by name
		{PostureNormal, "10.0.9.9", 445, "tcp", verdictAllowNewInt},                   // internal, never seen
		{PostureNormal, "203.0.113.66", 4444, "tcp", outbound.KindBlock},              // internet, never seen
		{PostureNormal, "169.254.169.254", 80, "tcp", outbound.KindMetadata},          // metadata
		{PostureNormal, "8.8.8.8", 53, "udp", outbound.KindDNS},                       // foreign resolver
		{PostureNormal, "10.0.3.7", 53, "udp", outbound.KindDNS},                      // even internal
		{PostureNormal, "10.0.0.2", 53, "udp", verdictAllow},                          // the configured resolver
		{PostureNormal, "192.0.2.10", 443, "tcp", verdictAllow},                       // control plane (fixed)
		{PostureNormal, "127.0.0.1", 6379, "tcp", verdictAllow},                       // loopback
		{PostureParanoia, "10.0.3.7", 5432, "tcp", verdictAllow},                      // established stays
		{PostureParanoia, "198.51.100.25", 587, "tcp", outbound.KindBlock},            // learned only: blocked
		{PostureParanoia, "10.0.9.9", 445, "tcp", outbound.KindNewInternal},           // lateral movement
		{PostureParanoia, "fd00:ec2::254", 80, "tcp", outbound.KindMetadata},          // metadata over IPv6
		{PostureParanoia, "192.0.2.10", 443, "tcp", verdictAllow},                     // fixed, always
		{PostureParanoia, "10.0.3.7", 5433, "tcp", outbound.KindNewInternal},          // other port
		{PostureParanoia, "10.0.3.7", 5432, "udp", outbound.KindNewInternal},          // other protocol
		{PostureNormal, "100.100.100.200", 80, "tcp", outbound.KindMetadata},          // a provider's metadata
		{PostureParanoia, "::ffff:169.254.169.254", 80, "tcp", outbound.KindMetadata}, // mapped
	}
	for _, c := range cases {
		r := dbRule
		r.Posture = c.posture
		n, _ := normalizeEgress(r, nil)
		comp := e.f.compile(n, nil, e.now)
		if got := comp.decide(netip.MustParseAddr(c.dst), c.port, c.proto); got != c.want {
			t.Errorf("%s %s:%d/%s = %s, want %s", c.posture, c.dst, c.port, c.proto, got, c.want)
		}
	}
	// Metadata the operator declares the host needs: allowed in normal only.
	e2 := esetup(t, func(p *EgressPolicy) { p.AllowMetadata = true })
	n, _ := normalizeEgress(dbRule, nil)
	if v := e2.f.compile(n, nil, e2.now).decide(netip.MustParseAddr("169.254.169.254"), 80, "tcp"); v != verdictAllow {
		t.Fatalf("declared metadata in normal: %s", v)
	}
	n.Posture = PostureParanoia
	if v := e2.f.compile(n, nil, e2.now).decide(netip.MustParseAddr("169.254.169.254"), 80, "tcp"); v != outbound.KindMetadata {
		t.Fatalf("metadata in paranoia: %s", v)
	}
}

// TestEgressSimulateApplyConfirm: the plan lists the commands and what the
// last 24 h would have blocked by executable (NT-90); apply names the plan.
func TestEgressSimulateApplyConfirm(t *testing.T) {
	e := esetup(t, nil)
	e.conns = []netconn.Conn{
		{Local: netip.MustParseAddrPort("10.0.2.15:41000"), Remote: netip.MustParseAddrPort("10.0.3.7:5432"), Inode: 7},
		{Local: netip.MustParseAddrPort("10.0.2.15:41001"), Remote: netip.MustParseAddrPort("203.0.113.66:4444"), Inode: 9},
		{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("203.0.113.5:50000"), Inode: 3},
	}
	r := dbRule
	sim := e.do(t, ActionSimulate, &r, "", e.a)
	p := sim.EgressPlan
	if sim.Result != ResultOK || p == nil || sim.Capability != CapabilityEgress || len(p.WouldBlock) != 1 {
		t.Fatalf("sim: %+v", sim)
	}
	if w := p.WouldBlock[0]; w.Dst != "203.0.113.66" || w.Port != 4444 || w.Kind != outbound.KindBlock || len(w.Exes) != 1 || w.Exes[0] != "/tmp/.x/beacon" {
		t.Fatalf("would block: %+v", w)
	}
	if len(p.Names["relay.example.com"]) != 1 || p.IPv6Unfiltered || len(p.EstablishedBlocked) != 0 {
		t.Fatalf("plan: %+v", p)
	}
	if strings.Join(p.Commands[len(p.Commands)-1], " ") != "/sbin/ip6tables -E "+egressChainNew+" "+EgressChain {
		t.Fatalf("last command: %v", p.Commands[len(p.Commands)-1])
	}
	if rep := e.do(t, ActionApply, &r, "deadbeef", e.a); rep.Reason != ReasonNoPlan {
		t.Fatalf("apply without its plan: %+v", rep)
	}
	sim = e.do(t, ActionSimulate, &r, "", e.a)
	other := r
	other.Posture = PostureParanoia
	if rep := e.do(t, ActionApply, &other, sim.PlanHash, e.a); rep.Reason != ReasonNoPlan {
		t.Fatalf("apply of another rule under this plan: %+v", rep)
	}
	sim = e.do(t, ActionSimulate, &r, "", e.a)
	if rep := e.do(t, ActionApply, &r, sim.PlanHash, e.a); rep.Result != ResultOK || !e.run.present {
		t.Fatalf("apply: %+v", rep)
	}
	if a := e.f.State().Egress; a == nil || a.Confirmed || len(a.Names["relay.example.com"].Addrs) != 1 {
		t.Fatalf("state: %+v", a)
	}
	other.Posture = PostureNormal
	other.Dests = other.Dests[:1]
	if rep := e.do(t, ActionConfirm, &other, "", e.a); rep.Reason != ReasonNotActive {
		t.Fatalf("confirm of another rule: %+v", rep)
	}
	if rep := e.do(t, ActionConfirm, &r, "", e.a); rep.Result != ResultOK || !e.f.State().Egress.Confirmed {
		t.Fatalf("confirm: %+v", rep)
	}
	// Steady: present, nothing to do.
	if reps := e.f.Tick(e.now.Add(time.Minute)); len(reps) != 0 {
		t.Fatalf("tick: %+v", reps)
	}
}

// TestEgressRefusesToBlockEstablished (NT-91, ST-330): apply is refused when
// an established destination would be blocked, whether the signed set says
// so (a name with no address) or the fence's own observation rates it
// established.
func TestEgressRefusesToBlockEstablished(t *testing.T) {
	e := esetup(t, nil)
	r := EgressRule{Posture: PostureNormal, Dests: []EgressDest{{Name: "db.example.com", Port: 5432, Proto: "tcp", State: outbound.StateEstablished}}}
	sim := e.do(t, ActionSimulate, &r, "", e.a)
	if len(sim.EgressPlan.EstablishedBlocked) != 1 {
		t.Fatalf("plan: %+v", sim.EgressPlan)
	}
	if rep := e.do(t, ActionApply, &r, sim.PlanHash, e.a); rep.Reason != ReasonEstablishedBlocked || e.run.present {
		t.Fatalf("apply: %+v", rep)
	}
	// The fence saw the database for 31 days; a paranoia set that forgot it.
	e2 := esetup(t, nil)
	e2.conns = []netconn.Conn{{Local: netip.MustParseAddrPort("10.0.2.15:41000"), Remote: netip.MustParseAddrPort("10.0.3.7:5432"), Inode: 7}}
	for d := 0; d <= 31; d++ {
		e2.f.sampleEgress(t0.Add(time.Duration(d-31) * 24 * time.Hour))
	}
	forgot := EgressRule{Posture: PostureParanoia, Dests: []EgressDest{{Addr: "10.0.3.7", Port: 5432, Proto: "tcp", State: outbound.StateLearned}}}
	sim = e2.do(t, ActionSimulate, &forgot, "", e2.a)
	if len(sim.EgressPlan.EstablishedBlocked) != 1 || !strings.Contains(sim.EgressPlan.EstablishedBlocked[0], "10.0.3.7:5432") {
		t.Fatalf("plan: %+v", sim.EgressPlan)
	}
	if rep := e2.do(t, ActionApply, &forgot, sim.PlanHash, e2.a); rep.Reason != ReasonEstablishedBlocked {
		t.Fatalf("apply: %+v", rep)
	}
	forgot.Dests[0].State = outbound.StateEstablished
	if rep := e2.apply(t, forgot, e2.a); rep.Result != ResultOK {
		t.Fatalf("with the database established: %+v", rep)
	}
}

// TestEgressLooseningNeedsReasonAndTwoInParanoia (BK-N218, ST-334).
func TestEgressLooseningNeedsReasonAndTwoInParanoia(t *testing.T) {
	e := esetup(t, nil)
	if rep := e.apply(t, dbRule, e.a); rep.Result != ResultOK {
		t.Fatalf("first set, one signature: %+v", rep)
	}
	para := dbRule
	para.Posture = PostureParanoia
	if rep := e.apply(t, para, e.a); rep.Result != ResultOK {
		t.Fatalf("switching to paranoia is one signature: %+v", rep)
	}
	more := para
	more.Dests = append(append([]EgressDest{}, para.Dests...), EgressDest{Addr: "10.0.4.4", Port: 6379, Proto: "tcp", State: outbound.StateEstablished})
	more.Reason = "cache moved"
	sim := e.do(t, ActionSimulate, &more, "", e.a)
	if rep := e.do(t, ActionApply, &more, sim.PlanHash, e.a); rep.Reason != ReasonSignatures {
		t.Fatalf("one signature to release under paranoia: %+v", rep)
	}
	more.Reason = ""
	sim = e.do(t, ActionSimulate, &more, "", e.a)
	if rep := e.do(t, ActionApply, &more, sim.PlanHash, e.a, e.b); rep.Reason != ReasonReasonRequired {
		t.Fatalf("no reason: %+v", rep)
	}
	more.Reason = "cache moved"
	if rep := e.apply(t, more, e.a, e.b); rep.Result != ResultOK {
		t.Fatalf("two signatures and a reason: %+v", rep)
	}
	back := more
	back.Posture, back.Reason = PostureNormal, "incident closed"
	sim = e.do(t, ActionSimulate, &back, "", e.a)
	if rep := e.do(t, ActionApply, &back, sim.PlanHash, e.a); rep.Reason != ReasonSignatures {
		t.Fatalf("leaving paranoia with one: %+v", rep)
	}
	if rep := e.do(t, ActionRemove, nil, "", e.a); rep.Reason != ReasonSignatures || !e.run.present {
		t.Fatalf("remove under paranoia with one: %+v", rep)
	}
	tighter := more
	tighter.Dests, tighter.Reason = more.Dests[:1], ""
	if rep := e.apply(t, tighter, e.a); rep.Result != ResultOK {
		t.Fatalf("tightening needs one and no reason: %+v", rep)
	}
	if rep := e.do(t, ActionRemove, nil, "", e.a, e.b); rep.Result != ResultOK || e.run.present || e.f.State().Egress != nil {
		t.Fatalf("remove with two: %+v", rep)
	}
}

// TestEgressRollback: no confirm restores the previous policy; the health
// check failing three times removes it (BK-N216).
func TestEgressRollback(t *testing.T) {
	e := esetup(t, nil)
	e.apply(t, dbRule, e.a)
	para := dbRule
	para.Posture = PostureParanoia
	sim := e.do(t, ActionSimulate, &para, "", e.a)
	if rep := e.do(t, ActionApply, &para, sim.PlanHash, e.a); rep.Result != ResultOK {
		t.Fatal(rep)
	}
	reps := e.f.Tick(e.now.Add(DefaultConfirm + time.Second))
	if len(reps) != 1 || reps[0].Reason != ReasonNotConfirmed || e.f.State().Egress.Rule.Posture != PostureNormal || !e.f.State().Egress.Confirmed {
		t.Fatalf("rollback to the confirmed normal policy: %+v %+v", reps, e.f.State().Egress)
	}
	e.health = false
	var last []Report
	for i := 0; i < HealthFailures; i++ {
		last = e.f.Tick(e.now.Add(time.Duration(10+i) * time.Minute))
	}
	if len(last) != 1 || last[0].Reason != ReasonHealth || e.f.State().Egress != nil || e.run.present {
		t.Fatalf("health: %+v", last)
	}
}

// TestEgressNamesRefresh (BK-N212, NT-93): the set follows the resolvers'
// answers after the TTL, never takes metadata or loopback from a name, keeps
// the old set when the resolvers fail, and clamps the TTL.
func TestEgressNamesRefresh(t *testing.T) {
	e := esetup(t, nil)
	e.ttl = 5 * time.Second // clamped to 60 s
	e.apply(t, dbRule, e.a)
	if exp := e.f.State().Egress.Names["relay.example.com"].Expires; exp.Sub(e.now) != NameTTLMin {
		t.Fatalf("ttl clamp: %v", exp.Sub(e.now))
	}
	if reps := e.f.Tick(e.now.Add(30 * time.Second)); len(reps) != 0 {
		t.Fatalf("before expiry: %+v", reps)
	}
	e.lookups["relay.example.com"] = []netip.Addr{netip.MustParseAddr("198.51.100.26"), netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("127.0.0.1")}
	reps := e.f.Tick(e.now.Add(2 * time.Minute))
	got := e.f.State().Egress.Names["relay.example.com"]
	if len(reps) != 1 || reps[0].Event != EventEgressNames || len(got.Addrs) != 1 || got.Addrs[0] != "198.51.100.26" {
		t.Fatalf("refresh: %+v %+v", reps, got)
	}
	e.lookErr = errors.New("timeout")
	reps = e.f.Tick(e.now.Add(4 * time.Minute))
	got = e.f.State().Egress.Names["relay.example.com"]
	if len(reps) != 0 || len(got.Addrs) != 1 || !strings.Contains(got.Error, "timeout") {
		t.Fatalf("resolver failure keeps the set: %+v %+v", reps, got)
	}
	e.lookErr = nil
	e.ttl = 48 * time.Hour
	var lots []netip.Addr
	for i := 0; i < 300; i++ {
		lots = append(lots, netip.AddrFrom4([4]byte{198, 51, byte(100 + i/256), byte(i)}))
	}
	e.lookups["relay.example.com"] = lots
	e.f.Tick(e.now.Add(10 * time.Minute))
	got = e.f.State().Egress.Names["relay.example.com"]
	if len(got.Addrs) != MaxAddrsPerName || got.Expires.Sub(e.now.Add(10*time.Minute)) != NameTTLMax {
		t.Fatalf("cap and max ttl: %d %v", len(got.Addrs), got.Expires)
	}
}

// TestEgressDriftStartClear (BK-N120, BK-N122).
func TestEgressDriftStartClear(t *testing.T) {
	e := esetup(t, nil)
	e.apply(t, dbRule, e.a)
	e.run.present = false // someone flushed the firewall
	reps := e.f.Tick(e.now.Add(time.Minute))
	if len(reps) != 1 || reps[0].Event != EventDriftReapplied || reps[0].Capability != CapabilityEgress || !e.run.present {
		t.Fatalf("drift: %+v", reps)
	}
	st := e.f.State()
	f2, err := New(e.f.policy, e.f.backend, e.run, st)
	if err != nil {
		t.Fatal(err)
	}
	if reps := f2.Start(e.now); len(reps) != 1 || reps[0].Event != EventStart || reps[0].Result != ResultOK {
		t.Fatalf("start: %+v", reps)
	}
	reps = f2.Clear()
	if len(reps) != 1 || reps[0].Event != EventCleared || f2.State().Egress != nil || e.run.present {
		t.Fatalf("clear: %+v", reps)
	}
	// Provisional at restart: back to the confirmed one it replaced (P-B).
	// Capability turned off locally: forgotten.
	sim := e.do(t, ActionSimulate, &dbRule, "", e.a)
	e.do(t, ActionApply, &dbRule, sim.PlanHash, e.a)
	f3, _ := New(e.f.policy, e.f.backend, e.run, e.f.State())
	if reps := f3.Start(e.now); len(reps) != 1 || reps[0].Reason != ReasonNotConfirmed || f3.State().Egress == nil || !f3.State().Egress.Confirmed {
		t.Fatalf("provisional: %+v", reps)
	}
	off := e.f.policy
	off.Egress = nil
	off.Ports = []uint16{80}
	f4, _ := New(off, e.f.backend, e.run, State{Egress: &EgressActive{Rule: dbRule, Confirmed: true}})
	if reps := f4.Start(e.now); len(reps) != 1 || reps[0].Reason != ReasonEgressOff || f4.State().Egress != nil {
		t.Fatalf("off: %+v", reps)
	}
	if rep, _ := f4.Handle(e.cmd(ActionSimulate, &dbRule, "", e.a), e.now); rep.Reason != ReasonEgressOff {
		t.Fatalf("egress command with the capability off: %+v", rep)
	}
}

func TestEgressCommandShape(t *testing.T) {
	e := esetup(t, nil)
	e.seq++
	c := Command{V: 1, ID: "both", Host: "web-01", Seq: e.seq, IssuedAt: e.now.Format(time.RFC3339), ExpiresAt: e.now.Add(time.Minute).Format(time.RFC3339),
		Action: ActionSimulate, Rule: Rule{Port: 80, Proto: "tcp", Allow: []string{"10.0.0.5"}}, Egress: &dbRule}
	w, _ := Sign(c, nil, "ana", e.a.priv)
	if rep, _ := e.f.Handle(w, e.now); rep.Reason != ReasonMalformed {
		t.Fatalf("rule and egress together: %+v", rep)
	}
	bad := EgressRule{Posture: PostureNormal, Dests: []EgressDest{{Addr: "203.0.113.9", Port: 443, Proto: "tcp", State: "learned"}}}
	if rep := e.do(t, ActionSimulate, &bad, "", e.a); rep.Reason != ReasonScope {
		t.Fatalf("internet by address: %+v", rep)
	}
	if _, err := New(Policy{Host: "h", Operators: e.f.policy.Operators, Egress: &EgressPolicy{Backend: NFTEgress{Path: "/usr/sbin/nft"}}}, e.f.backend, e.run, State{}); err == nil {
		t.Fatal("egress without a resolver")
	}
	if e.f.PolicyReport().Policy.Egress.RequiredLoosen != 2 {
		t.Fatal("default required_loosen is 2 and is reported")
	}
}

// TestEgressBackends: each backend keeps its own chain or table on the
// output hook (BK-N211), in the order of the policy, with rate-limited
// logging per kind (BK-N217).
func TestEgressBackends(t *testing.T) {
	e := esetup(t, nil)
	n, _ := normalizeEgress(dbRule, nil)
	c := e.f.compile(n, nil, e.now)
	steps := IPTablesEgress{IPTables: "/sbin/iptables"}.InstallSteps(c)
	var lines []string
	for _, s := range steps {
		if !s.MayFail {
			lines = append(lines, strings.Join(s.Argv[1:], " "))
		}
	}
	all := strings.Join(lines, "\n")
	idx := func(s string) int {
		i := strings.Index(all, s)
		if i < 0 {
			t.Fatalf("missing %q in\n%s", s, all)
		}
		return i
	}
	order := []string{
		"-A " + egressChainNew + " -o lo -j RETURN",
		"-A " + egressChainNew + " -m conntrack --ctdir REPLY -j RETURN",
		"-A " + egressChainNew + " -d 192.0.2.10/32 -p tcp --dport 443 -j RETURN",
		"-A " + egressChainNew + " -d 10.0.0.2/32 -p udp --dport 53 -j RETURN",
		"-A " + egressChainNew + " -d 169.254.169.254/32 -j " + egressLogMeta,
		"-A " + egressChainNew + " -p udp --dport 53 -j " + egressLogDNS,
		"-A " + egressChainNew + " -d 10.0.3.7/32 -p tcp --dport 5432 -j RETURN",
		"-A " + egressChainNew + " -d 198.51.100.25/32 -p tcp --dport 587 -j RETURN",
		"-A " + egressChainNew + " -d 10.0.0.0/8 -j " + egressLogNewInt,
		"-A " + egressChainNew + " -d 10.0.0.0/8 -j RETURN",
		"-A " + egressChainNew + " -j " + egressLogBlock,
		"-A " + egressChainNew + " -j DROP",
		"-I OUTPUT 1 -j " + egressChainNew,
		"-E " + egressChainNew + " " + EgressChain,
	}
	for i := 1; i < len(order); i++ {
		if idx(order[i-1]) > idx(order[i]) {
			t.Errorf("%q must come before %q", order[i-1], order[i])
		}
	}
	if strings.Contains(all, "fd00:ec2::254") {
		t.Fatal("no IPv6 address in the iptables family")
	}
	if strings.Count(all, "--limit 1/second") != 4 {
		t.Fatal("one rate limit per kind")
	}
	for _, s := range (IPTablesEgress{IPTables: "/sbin/iptables"}).RemoveSteps() {
		if strings.Contains(strings.Join(s.Argv, " "), "INPUT") || !s.MayFail {
			t.Fatalf("remove touches only egress, tolerantly: %v", s)
		}
	}
	nf := NFTEgress{Path: "/usr/sbin/nft"}.InstallSteps(c)
	if len(nf) != 1 || len(nf[0].Argv) != 2 {
		t.Fatalf("nft: one transaction: %+v", nf)
	}
	nft := nf[0].Argv[1]
	for _, want := range []string{"add table inet possessio_fence_egress ; delete table inet possessio_fence_egress ; add table",
		"type filter hook output priority 0", "ct direction reply accept", "ip6 daddr fd00:ec2::254/128", "ip daddr 10.0.3.7/32 tcp dport 5432 accept",
		`log prefix "possessio-egress-block " flags skuid`} {
		if !strings.Contains(nft, want) {
			t.Errorf("nft lacks %q", want)
		}
	}
	ns := NetshEgress{Path: `C:\Windows\System32\netsh.exe`}.InstallSteps(c)
	j := ""
	for _, s := range ns {
		j += strings.Join(s.Argv, " ") + "\n"
	}
	if !strings.Contains(j, "dir=out action=block remoteip=169.254.169.254/32") || strings.Contains(j, "dir=in") {
		t.Fatalf("netsh: %s", j)
	}
}
