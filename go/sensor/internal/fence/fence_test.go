// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/netconn"
)

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

type op struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newOp(id string) op {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return op{id, pub, priv}
}

type fakeRunner struct {
	runs    [][]string
	present bool
	fail    map[string]bool
}

func (r *fakeRunner) Run(argv []string) ([]byte, error) {
	r.runs = append(r.runs, argv)
	j := strings.Join(argv, " ")
	for k := range r.fail {
		if strings.Contains(j, k) {
			return nil, fmt.Errorf("exit 1")
		}
	}
	if strings.Contains(j, " -S INPUT") || strings.Contains(j, "list table") {
		if r.present {
			return []byte("-A INPUT -p tcp -m tcp --dport 80 -j POSSESSIO-FENCE-80\n"), nil
		}
		return nil, fmt.Errorf("absent")
	}
	if strings.Contains(j, "-I INPUT") || strings.Contains(j, "add table") {
		r.present = true
	}
	if strings.Contains(j, "-D INPUT") || strings.Contains(j, "delete table") {
		r.present = false
	}
	return nil, nil
}

type env struct {
	f      *Fence
	run    *fakeRunner
	a, b   op
	seq    uint64
	conns  []netconn.Conn
	health bool
	now    time.Time
}

func setup(t *testing.T, required int) *env {
	e := &env{run: &fakeRunner{}, a: newOp("ana"), b: newOp("bruno"), health: true, now: t0}
	pol := Policy{Host: "web-01", Ports: []uint16{80, 443}, Operators: map[string]ed25519.PublicKey{"ana": e.a.pub, "bruno": e.b.pub}, RequiredApply: required}
	f, err := New(pol, IPTables{IPTables: "/sbin/iptables", IP6Tables: "/sbin/ip6tables"}, e.run, State{})
	if err != nil {
		t.Fatal(err)
	}
	f.Conns = func() []netconn.Conn { return e.conns }
	f.Health = func() bool { return e.health }
	e.f = f
	e.conns = []netconn.Conn{
		{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("10.0.0.5:4000")},
		{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("203.0.113.7:4001")},
	}
	return e
}

var rule = Rule{Port: 80, Proto: "tcp", Allow: []string{"10.0.0.5/32"}}

func (e *env) cmd(action string, mut func(*Command), signers ...op) []byte {
	e.seq++
	c := Command{V: 1, ID: fmt.Sprintf("id-%d", e.seq), Host: "web-01", Seq: e.seq,
		IssuedAt: e.now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: e.now.Add(10 * time.Minute).Format(time.RFC3339),
		Action: action, Rule: rule}
	if mut != nil {
		mut(&c)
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

func (e *env) handle(t *testing.T, w []byte) Report {
	t.Helper()
	r, _ := e.f.Handle(w, e.now)
	return r
}

func (e *env) simulate(t *testing.T) Report {
	r := e.handle(t, e.cmd(ActionSimulate, nil, e.a))
	if r.Result != ResultOK || r.Plan == nil {
		t.Fatalf("simulate: %+v", r)
	}
	return r
}

// NT-30 (BK-N112, BK-N113, BK-N123)
func TestNT30Refusals(t *testing.T) {
	e := setup(t, 2)
	ghost := newOp("ana")
	cases := map[string][]byte{
		ReasonBadSignature: e.cmd(ActionSimulate, nil, ghost),
		ReasonExpired:      e.cmd(ActionSimulate, func(c *Command) { c.ExpiresAt = e.now.Add(-time.Second).Format(time.RFC3339) }, e.a),
		ReasonNotYetValid:  e.cmd(ActionSimulate, func(c *Command) { c.IssuedAt = e.now.Add(5 * time.Minute).Format(time.RFC3339) }, e.a),
		ReasonTooLong:      e.cmd(ActionSimulate, func(c *Command) { c.ExpiresAt = e.now.Add(30 * time.Minute).Format(time.RFC3339) }, e.a),
		ReasonOtherHost:    e.cmd(ActionSimulate, func(c *Command) { c.Host = "web-02" }, e.a),
	}
	for want, w := range cases {
		if r := e.handle(t, w); r.Result != ResultRefused || r.Reason != want {
			t.Errorf("%s: got %+v", want, r)
		}
	}
	good := e.cmd(ActionSimulate, nil, e.a)
	if r := e.handle(t, good); r.Result != ResultOK {
		t.Fatalf("good: %+v", r)
	}
	if r := e.handle(t, good); r.Reason != ReasonReplay {
		t.Fatalf("replay: %+v", r)
	}
	plan := e.f.LastPlanHash()
	one := e.cmd(ActionApply, func(c *Command) { c.PlanHash = plan }, e.a)
	if r := e.handle(t, one); r.Reason != ReasonSignatures {
		t.Fatalf("one signature of two: %+v", r)
	}
	same := e.cmd(ActionApply, func(c *Command) { c.PlanHash = plan }, e.a, e.a)
	if r := e.handle(t, same); r.Reason != ReasonSignatures {
		t.Fatalf("same operator twice: %+v", r)
	}
	two := e.cmd(ActionApply, func(c *Command) { c.PlanHash = plan; c.AcceptUnseenGate = false }, e.a, e.b)
	if r := e.handle(t, two); r.Result != ResultOK {
		t.Fatalf("two signatures: %+v", r)
	}
}

// NT-31 (BK-N114)
func TestNT31Scope(t *testing.T) {
	e := setup(t, 1)
	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("10.1.%d.0/24", i)
	}
	for name, r := range map[string]Rule{
		"port":   {Port: 8080, Proto: "tcp", Allow: []string{"10.0.0.5/32"}},
		"ssh":    {Port: 22, Proto: "tcp", Allow: []string{"10.0.0.5/32"}},
		"many":   {Port: 80, Proto: "tcp", Allow: many},
		"prefix": {Port: 80, Proto: "tcp", Allow: []string{"10.0.0.5/33"}},
		"udp":    {Port: 80, Proto: "udp", Allow: []string{"10.0.0.5/32"}},
		"none":   {Port: 80, Proto: "tcp"},
	} {
		rr := r
		got := e.handle(t, e.cmd(ActionSimulate, func(c *Command) { c.Rule = rr }, e.a))
		if got.Result != ResultRefused || got.Reason != ReasonScope {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if len(e.run.runs) != 0 {
		t.Fatalf("ran commands: %v", e.run.runs)
	}
}

// NT-32 (BK-N115, BK-N119)
func TestNT32Backends(t *testing.T) {
	r, _ := normalize(Rule{Port: 80, Proto: "tcp", Allow: []string{"10.0.0.5/32", "2001:db8::/64"}})
	ipt := IPTables{IPTables: "/sbin/iptables", IP6Tables: "/sbin/ip6tables"}.ApplyCmds(r)
	j := join(ipt)
	for _, must := range []string{
		"/sbin/iptables -N POSSESSIO-FENCE-80",
		"/sbin/iptables -A POSSESSIO-FENCE-80 -i lo -j RETURN",
		"/sbin/iptables -A POSSESSIO-FENCE-80 -s 10.0.0.5/32 -j RETURN",
		"/sbin/iptables -A POSSESSIO-FENCE-80 -j DROP",
		"/sbin/iptables -I INPUT 1 -p tcp --dport 80 -j POSSESSIO-FENCE-80",
		"/sbin/ip6tables -A POSSESSIO-FENCE-80 -s 2001:db8::/64 -j RETURN",
		"/sbin/ip6tables -A POSSESSIO-FENCE-80 -j DROP",
	} {
		if !strings.Contains(j, must) {
			t.Errorf("iptables missing %q in\n%s", must, j)
		}
	}
	if strings.Contains(j, "/sbin/ip6tables -A POSSESSIO-FENCE-80 -s 10.0.0.5") {
		t.Error("v4 source in ip6tables")
	}
	n := join(NFT{Path: "/usr/sbin/nft"}.ApplyCmds(r))
	for _, must := range []string{"add table inet possessio_fence_80", "iif lo accept", "ip saddr { 10.0.0.5/32 } accept", "ip6 saddr { 2001:db8::/64 } accept", "tcp dport 80 drop"} {
		if !strings.Contains(n, must) {
			t.Errorf("nft missing %q in\n%s", must, n)
		}
	}
	w := NetshCmds(`C:\Windows\System32\netsh.exe`, r)
	wj := join(w)
	if !strings.Contains(wj, "name=Possessio Fence 80") || !strings.Contains(wj, "action=block") || !strings.Contains(wj, "localport=80") {
		t.Fatalf("netsh: %s", wj)
	}
	ranges := Complement(r.prefixes)
	want := []string{"0.0.0.0-10.0.0.4", "10.0.0.6-126.255.255.255", "128.0.0.0-255.255.255.255", "::-::", "::2-2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8:0:1::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}
	if strings.Join(ranges, ",") != strings.Join(want, ",") {
		t.Fatalf("complement\n got %v\nwant %v", ranges, want)
	}
}

func join(cmds [][]string) string {
	var b strings.Builder
	for _, c := range cmds {
		b.WriteString(strings.Join(c, " "))
		b.WriteString("\n")
	}
	return b.String()
}

// NT-33 (BK-N115)
func TestNT33ApplyNeedsFreshMatchingSimulation(t *testing.T) {
	e := setup(t, 1)
	if r := e.handle(t, e.cmd(ActionApply, func(c *Command) { c.PlanHash = strings.Repeat("0", 64) }, e.a)); r.Reason != ReasonNoPlan {
		t.Fatalf("no plan: %+v", r)
	}
	e.simulate(t)
	plan := e.f.LastPlanHash()
	other := e.cmd(ActionApply, func(c *Command) {
		c.PlanHash = plan
		c.Rule = Rule{Port: 443, Proto: "tcp", Allow: []string{"10.0.0.5/32"}}
	}, e.a)
	if r := e.handle(t, other); r.Reason != ReasonNoPlan {
		t.Fatalf("other rule: %+v", r)
	}
	e.now = e.now.Add(31 * time.Minute)
	if r := e.handle(t, e.cmd(ActionApply, func(c *Command) { c.PlanHash = plan }, e.a)); r.Reason != ReasonNoPlan {
		t.Fatalf("stale: %+v", r)
	}
}

// NT-34 (BK-N115, BK-N116)
func TestNT34SimulationAndLockout(t *testing.T) {
	e := setup(t, 1)
	e.conns = e.conns[1:] // only the bypassing source, no gate
	r := e.simulate(t)
	if r.Plan.AllowedSourceSeen || len(r.Plan.WouldBlock) != 1 || r.Plan.WouldBlock[0] != "203.0.113.7" {
		t.Fatalf("plan %+v", r.Plan)
	}
	plan := e.f.LastPlanHash()
	if got := e.handle(t, e.cmd(ActionApply, func(c *Command) { c.PlanHash = plan }, e.a)); got.Reason != ReasonLockout {
		t.Fatalf("lockout: %+v", got)
	}
	if got := e.handle(t, e.cmd(ActionApply, func(c *Command) { c.PlanHash = plan; c.AcceptUnseenGate = true }, e.a)); got.Result != ResultOK {
		t.Fatalf("explicit: %+v", got)
	}
}

func (e *env) applied(t *testing.T) {
	e.simulate(t)
	plan := e.f.LastPlanHash()
	if r := e.handle(t, e.cmd(ActionApply, func(c *Command) { c.PlanHash = plan }, e.a)); r.Result != ResultOK || !e.run.present {
		t.Fatalf("apply: %+v", r)
	}
}

// NT-35 (BK-N117)
func TestNT35NotConfirmedRollsBack(t *testing.T) {
	e := setup(t, 1)
	e.applied(t)
	e.now = e.now.Add(4 * time.Minute)
	if rs := e.f.Tick(e.now); len(rs) != 0 || !e.run.present {
		t.Fatalf("too early: %+v", rs)
	}
	e.now = e.now.Add(2 * time.Minute)
	rs := e.f.Tick(e.now)
	if len(rs) != 1 || rs[0].Event != EventRolledBack || rs[0].Reason != ReasonNotConfirmed || e.run.present {
		t.Fatalf("got %+v present=%v", rs, e.run.present)
	}
}

// NT-36 (BK-N118)
func TestNT36HealthRollsBack(t *testing.T) {
	e := setup(t, 1)
	e.applied(t)
	if r := e.handle(t, e.cmd(ActionConfirm, nil, e.a)); r.Result != ResultOK {
		t.Fatalf("confirm %+v", r)
	}
	e.now = e.now.Add(time.Hour)
	if rs := e.f.Tick(e.now); len(rs) != 0 {
		t.Fatalf("confirmed rule must stay: %+v", rs)
	}
	e.health = false
	e.f.Tick(e.now)
	e.f.Tick(e.now)
	rs := e.f.Tick(e.now)
	if len(rs) != 1 || rs[0].Reason != ReasonHealth || e.run.present {
		t.Fatalf("got %+v", rs)
	}
}

// NT-37 (BK-N120)
func TestNT37DriftReapplied(t *testing.T) {
	e := setup(t, 1)
	e.applied(t)
	e.handle(t, e.cmd(ActionConfirm, nil, e.a))
	e.run.present = false // firewall reload
	rs := e.f.Tick(e.now)
	if len(rs) != 1 || rs[0].Event != EventDriftReapplied || !e.run.present {
		t.Fatalf("got %+v", rs)
	}
}

// NT-38 (BK-N120)
func TestNT38RestartReappliesOnlyConfirmed(t *testing.T) {
	e := setup(t, 1)
	e.applied(t)
	st := e.f.State()
	run := &fakeRunner{}
	f, _ := New(e.f.policy, e.f.backend, run, st)
	f.Start(e.now)
	if run.present {
		t.Fatal("provisional rule reapplied after restart")
	}
	e.handle(t, e.cmd(ActionConfirm, nil, e.a))
	run2 := &fakeRunner{}
	f2, _ := New(e.f.policy, e.f.backend, run2, e.f.State())
	f2.Start(e.now)
	if !run2.present {
		t.Fatal("confirmed rule not reapplied")
	}
	if f2.State().LastSeq != e.f.State().LastSeq {
		t.Fatal("sequence lost across restart")
	}
}

// NT-39 (BK-N119)
func TestNT39ExecAllowList(t *testing.T) {
	r := ExecRunner{Allowed: []string{"/sbin/iptables"}}
	if _, err := r.Run([]string{"iptables", "-L"}); err == nil {
		t.Fatal("relative path ran")
	}
	if _, err := r.Run([]string{"/bin/sh", "-c", "id"}); err == nil {
		t.Fatal("shell ran")
	}
}

func TestRemoveAndClear(t *testing.T) {
	e := setup(t, 1)
	e.applied(t)
	if r := e.handle(t, e.cmd(ActionRemove, nil, e.a)); r.Result != ResultOK || e.run.present {
		t.Fatalf("remove %+v", r)
	}
	e.applied(t)
	e.f.Clear()
	if e.run.present || len(e.f.State().Active) != 0 {
		t.Fatal("clear left a rule")
	}
}

func TestAuditCarriesArgv(t *testing.T) {
	e := setup(t, 1)
	e.simulate(t)
	plan := e.f.LastPlanHash()
	r := e.handle(t, e.cmd(ActionApply, func(c *Command) { c.PlanHash = plan }, e.a))
	if len(r.Ran) == 0 || r.Ran[0].Argv[0] != "/sbin/iptables" {
		t.Fatalf("report %+v", r)
	}
}

func TestMarkerDoesNotMatchLongerPort(t *testing.T) {
	m := IPTables{IPTables: "/sbin/iptables"}.Marker(80)
	if hasLineEnding("-A INPUT -p tcp -m tcp --dport 8080 -j POSSESSIO-FENCE-8080\n", m) {
		t.Fatal("port 8080 chain taken for port 80")
	}
	if !hasLineEnding("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 80 -j POSSESSIO-FENCE-80\n", m) {
		t.Fatal("port 80 chain not found")
	}
}

var rule2 = Rule{Port: 80, Proto: "tcp", Allow: []string{"10.0.0.0/24"}}

func (e *env) replaceWith(t *testing.T, r Rule) Report {
	t.Helper()
	if s := e.handle(t, e.cmd(ActionSimulate, func(c *Command) { c.Rule = r }, e.a)); s.Result != ResultOK {
		t.Fatalf("simulate: %+v", s)
	}
	plan := e.f.LastPlanHash()
	return e.handle(t, e.cmd(ActionApply, func(c *Command) { c.Rule = r; c.PlanHash = plan }, e.a))
}

func (e *env) confirmed(t *testing.T) {
	t.Helper()
	e.applied(t)
	if r := e.handle(t, e.cmd(ActionConfirm, nil, e.a)); r.Result != ResultOK {
		t.Fatalf("confirm: %+v", r)
	}
}

// P-B (variante A): sem confirm, o rollback volta à regra confirmada anterior, não deixa a porta aberta.
func TestPBNotConfirmedRestoresPreviousConfirmedRule(t *testing.T) {
	e := setup(t, 1)
	e.confirmed(t)
	if r := e.replaceWith(t, rule2); r.Result != ResultOK {
		t.Fatalf("apply rule2: %+v", r)
	}
	e.now = e.now.Add(6 * time.Minute)
	rs := e.f.Tick(e.now)
	if len(rs) != 1 || rs[0].Event != EventRolledBack || rs[0].Reason != ReasonNotConfirmed {
		t.Fatalf("got %+v", rs)
	}
	a := e.f.st.Active[80]
	if a == nil || !a.Confirmed || strings.Join(a.Allow, ",") != "10.0.0.5/32" || !e.run.present {
		t.Fatalf("regra anterior não voltou: %+v present=%v", a, e.run.present)
	}
	last := strings.Join(e.run.runs[len(e.run.runs)-1], " ") + strings.Join(e.run.runs[len(e.run.runs)-2], " ")
	if !strings.Contains(strings.Join(flat(e.run.runs), " "), "10.0.0.5/32") || last == "" {
		t.Fatal("regra anterior não foi reinstalada")
	}
}

func flat(rs [][]string) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r...)
	}
	return out
}

// P-B: falha do backend ao trocar também volta à regra confirmada.
func TestPBBackendFailureRestoresPreviousConfirmedRule(t *testing.T) {
	e := setup(t, 1)
	e.confirmed(t)
	e.run.fail = map[string]bool{"10.0.0.0/24": true}
	r := e.replaceWith(t, rule2)
	if r.Result != ResultRefused || r.Reason != ReasonBackend {
		t.Fatalf("got %+v", r)
	}
	a := e.f.st.Active[80]
	if a == nil || !a.Confirmed || strings.Join(a.Allow, ",") != "10.0.0.5/32" || !e.run.present {
		t.Fatalf("regra anterior não voltou: %+v present=%v", a, e.run.present)
	}
}

// P-B: o rollback por saúde continua removendo tudo.
func TestPBHealthRollbackStillRemovesEverything(t *testing.T) {
	e := setup(t, 1)
	e.confirmed(t)
	e.health = false
	for i := 0; i < HealthFailures; i++ {
		e.now = e.now.Add(30 * time.Second)
		e.f.Tick(e.now)
	}
	if e.f.st.Active[80] != nil || e.run.present {
		t.Fatal("rollback por saúde deveria tirar a regra")
	}
}

// P-C (variante A): confirm depois do prazo é recusado e o rollback é imediato.
func TestPCLateConfirmIsRefusedAndRollsBack(t *testing.T) {
	e := setup(t, 1)
	e.applied(t)
	e.now = e.now.Add(5*time.Minute + time.Second)
	r := e.handle(t, e.cmd(ActionConfirm, nil, e.a))
	if r.Result != ResultRefused || r.Reason != ReasonConfirmClosed {
		t.Fatalf("got %+v", r)
	}
	if e.f.st.Active[80] != nil || e.run.present {
		t.Fatal("confirm atrasado deveria desfazer na hora")
	}
}

// outOfScopeState é o estado com uma regra confirmada na porta 8080, que não está em ports (80, 443).
func outOfScopeState() State {
	return State{LastSeq: 9, Active: map[uint16]*Active{8080: {Port: 8080, Allow: []string{"10.0.0.5/32"},
		AppliedAt: t0.Add(-time.Hour), ConfirmBy: t0.Add(-55 * time.Minute), Confirmed: true}}}
}

func newOutOfScope(t *testing.T) (*Fence, *fakeRunner) {
	e := setup(t, 1)
	run := &fakeRunner{}
	f, err := New(e.f.policy, e.f.backend, run, outOfScopeState())
	if err != nil {
		t.Fatal(err)
	}
	return f, run
}

// BK-N122, BK-N120: o clear remove também a regra de porta que saiu de ports.
func TestClearRemovesActiveRuleOutsidePorts(t *testing.T) {
	f, run := newOutOfScope(t)
	reps := f.Clear()
	if !strings.Contains(join(run.runs), "-X POSSESSIO-FENCE-8080") {
		t.Fatalf("clear did not remove the 8080 chain: %v", run.runs)
	}
	if _, left := f.State().Active[8080]; left {
		t.Fatal("8080 still in state after clear")
	}
	var got []uint16
	for _, r := range reps {
		if r.Event != EventCleared || r.Reason != ReasonBreakGlass {
			t.Fatalf("bad report %+v", r)
		}
		got = append(got, r.Port)
	}
	if fmt.Sprint(got) != "[80 443 8080]" {
		t.Fatalf("cleared ports %v", got)
	}
}

// BK-N114, BK-N120: no início, regra confirmada fora do escopo local é removida, não reaplicada.
func TestStartRemovesConfirmedRuleOutsidePorts(t *testing.T) {
	f, run := newOutOfScope(t)
	reps := f.Start(t0)
	j := join(run.runs)
	if strings.Contains(j, "-I INPUT") || strings.Contains(j, "-A POSSESSIO-FENCE-8080") {
		t.Fatalf("out-of-scope rule reinstalled: %v", run.runs)
	}
	if !strings.Contains(j, "-X POSSESSIO-FENCE-8080") {
		t.Fatalf("out-of-scope rule not removed: %v", run.runs)
	}
	if _, left := f.State().Active[8080]; left {
		t.Fatal("8080 still in state")
	}
	if len(reps) != 1 || reps[0].Event != EventRolledBack || reps[0].Reason != ReasonScope || reps[0].Port != 8080 {
		t.Fatalf("reports %+v", reps)
	}
}

// BK-N114: o ciclo também não reaplica (drift) regra fora do escopo; ela é removida.
func TestTickRemovesConfirmedRuleOutsidePorts(t *testing.T) {
	f, run := newOutOfScope(t)
	f.Health = func() bool { return true }
	reps := f.Tick(t0)
	if strings.Contains(join(run.runs), "-I INPUT") {
		t.Fatalf("out-of-scope rule reinstalled by tick: %v", run.runs)
	}
	if _, left := f.State().Active[8080]; left || len(reps) != 1 || reps[0].Reason != ReasonScope {
		t.Fatalf("reports %+v left=%v", reps, left)
	}
}

// The console's operators screen shows which operator keys and how many
// signatures each server's fence accepts, as the fence itself reports them:
// key ids and SHA-256 fingerprints, never the keys' private halves.
func TestPolicyReport(t *testing.T) {
	e := setup(t, 2)
	r := e.f.PolicyReport()
	if r.Event != EventPolicy || r.Result != ResultOK || r.Policy == nil {
		t.Fatalf("report %+v", r)
	}
	p := r.Policy
	if p.Host != "web-01" || p.RequiredApply != 2 || len(p.Ports) != 2 || p.ConfirmSeconds != int(DefaultConfirm/time.Second) {
		t.Fatalf("policy %+v", p)
	}
	if len(p.Operators) != 2 || p.Operators[0].ID != "ana" || p.Operators[1].ID != "bruno" {
		t.Fatalf("operators %+v", p.Operators)
	}
	want := sha256.Sum256(e.a.pub)
	if p.Operators[0].SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("fingerprint %s", p.Operators[0].SHA256)
	}
}

// Um confirm repetido sobre regra já confirmada, depois da janela, não pode tirar a proteção (BK-N117).
func TestRepeatedConfirmOnConfirmedRuleKeepsIt(t *testing.T) {
	e := setup(t, 1)
	e.applied(t)
	if r := e.handle(t, e.cmd(ActionConfirm, nil, e.a)); r.Result != ResultOK {
		t.Fatalf("confirm %+v", r)
	}
	e.now = e.now.Add(time.Hour) // muito depois da janela de confirmação
	r := e.handle(t, e.cmd(ActionConfirm, nil, e.a))
	if !e.run.present {
		t.Fatalf("a regra confirmada foi removida por um confirm repetido: %+v", r)
	}
	if r.Result != ResultOK {
		t.Fatalf("confirm repetido de regra confirmada deve ser aceito sem efeito: %+v", r)
	}
	if a := e.f.State().Active; len(a) != 1 {
		t.Fatalf("estado perdeu a regra confirmada: %+v", a)
	}
}
