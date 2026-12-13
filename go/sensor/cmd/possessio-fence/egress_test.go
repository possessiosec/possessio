// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/fence"
	"possessio/sensor/internal/netconn"
)

// withEgress turns the capability on in the test configuration, with a fake
// resolver: the control plane is 127.0.0.1 (an address), relay.example.com
// resolves to 198.51.100.25.
func withEgress(t *testing.T, e *env, mut func(*EgressConfig)) {
	t.Helper()
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.Egress = &EgressConfig{Enabled: true, Resolvers: []string{"10.0.0.2"}, TimeServers: []string{"10.0.0.3"},
		AlwaysAllow: []AllowEntry{{Addr: "10.0.0.9", Port: 514, Proto: "udp", Why: "syslog"}}}
	if mut != nil {
		mut(c.Egress)
	}
	b, _ = json.Marshal(c)
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	prev := egressLookup
	egressLookup = func(n string) ([]netip.Addr, time.Duration, error) {
		if n == "relay.example.com" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.25")}, 300 * time.Second, nil
		}
		return nil, 0, errors.New("nxdomain")
	}
	t.Cleanup(func() { egressLookup = prev })
}

type egressFake struct {
	fakeRunner
	egress bool
}

func (r *egressFake) Run(argv []string) ([]byte, error) {
	j := strings.Join(argv, " ")
	switch {
	case strings.Contains(j, "-E POSSESSIO-FENCE-EGRESS-NEW POSSESSIO-FENCE-EGRESS"):
		r.egress = true
	case strings.HasSuffix(j, "-X POSSESSIO-FENCE-EGRESS"):
		r.egress = false
	case strings.HasSuffix(j, "-S OUTPUT") && r.egress:
		return []byte("-A OUTPUT -j POSSESSIO-FENCE-EGRESS\n"), nil
	case strings.HasSuffix(j, "-S POSSESSIO-FENCE-EGRESS") && r.egress:
		return []byte("-A POSSESSIO-FENCE-EGRESS -j DROP\n"), nil
	}
	return r.fakeRunner.Run(argv)
}

// TestEgressThroughTheControlPlane: the egress capability end to end with
// the reference command queue: simulate shows what would be blocked and by
// which executable, apply names the plan, confirm, local clear removes it.
func TestEgressThroughTheControlPlane(t *testing.T) {
	e := setup(t)
	withEgress(t, e, nil)
	fw := &egressFake{}
	d, err := newDaemonFromFile(e.cfgPath, fw)
	if err != nil {
		t.Fatal(err)
	}
	pol := d.fence.PolicyReport().Policy.Egress
	if pol == nil || pol.Backend != "iptables" || len(pol.Fixed) != 3 || pol.RequiredLoosen != 2 {
		t.Fatalf("policy: %+v", pol)
	}
	d.fence.Conns = func() []netconn.Conn {
		return []netconn.Conn{{Local: netip.MustParseAddrPort("10.0.2.15:41000"), Remote: netip.MustParseAddrPort("203.0.113.66:4444"), Inode: 9}}
	}
	d.fence.Listen = func() (map[uint16]bool, error) { return map[uint16]bool{80: true}, nil }
	d.fence.Owners = func(map[uint64]bool) map[uint64]string { return map[uint64]string{9: "/var/www/html/up/x.php"} }
	policy := filepath.Join(e.base, "egress.json")
	if err := os.WriteFile(policy, []byte(`{"posture":"normal","dests":[{"addr":"10.0.3.7","port":5432,"proto":"tcp","state":"established"},
		{"name":"relay.example.com","port":587,"proto":"tcp","state":"learned"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	signE := func(action, plan string) []byte {
		e.seq++
		args := []string{"sign", "--key", e.opKey, "--key-id", "ana", "--host", "web-01", "--seq", itoa(e.seq), "--action", action, "--egress-file", policy}
		if plan != "" {
			args = append(args, "--plan-hash", plan)
		}
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 0 {
			t.Fatalf("sign: %s", errb.String())
		}
		return bytes.TrimSpace(out.Bytes())
	}
	now := time.Now()
	e.push(signE("simulate", ""))
	d.cycle(now)
	reps := e.sink.reports(t)
	if len(reps) != 1 || reps[0].EgressPlan == nil || len(reps[0].EgressPlan.WouldBlock) != 1 ||
		reps[0].EgressPlan.WouldBlock[0].Exes[0] != "/var/www/html/up/x.php" {
		t.Fatalf("simulate: %+v %v", reps, e.sink.bad)
	}
	plan := strings.Join(func() []string {
		var s []string
		for _, c := range reps[0].EgressPlan.Commands {
			s = append(s, strings.Join(c, " "))
		}
		return s
	}(), "\n")
	for _, want := range []string{"-d 127.0.0.1/32 -p tcp --dport", "-d 10.0.0.9/32 -p udp --dport 514 -j RETURN", "-d 10.0.0.3/32 -p udp --dport 123 -j RETURN"} {
		if !strings.Contains(plan, want) {
			t.Errorf("plan lacks %q", want)
		}
	}
	e.push(signE("apply", reps[0].PlanHash))
	d.cycle(now)
	e.push(signE("confirm", ""))
	d.cycle(now)
	if !fw.egress || d.fence.State().Egress == nil || !d.fence.State().Egress.Confirmed {
		t.Fatalf("not applied: %+v", e.sink.reports(t))
	}
	var out, errb bytes.Buffer
	if code := runClear(e.cfgPath, fw, &out, &errb); code != 0 || fw.egress {
		t.Fatalf("clear %d %s", code, errb.String())
	}
	d.cycle(now)
	if fw.egress {
		t.Fatal("cleared egress reapplied")
	}
}

func TestEgressConfigRefusals(t *testing.T) {
	for name, mut := range map[string]func(*EgressConfig){
		"no resolver":  func(c *EgressConfig) { c.Resolvers = nil },
		"bad resolver": func(c *EgressConfig) { c.Resolvers = []string{"dns.example.com"} },
		"bad allow": func(c *EgressConfig) {
			c.AlwaysAllow = []AllowEntry{{Addr: "10.0.0.9", Port: 514, Proto: "icmp", Why: "x"}}
		},
		"no why":       func(c *EgressConfig) { c.AlwaysAllow = []AllowEntry{{Addr: "10.0.0.9", Port: 514, Proto: "udp"}} },
		"bad metadata": func(c *EgressConfig) { c.MetadataExtra = []string{"meta.example.com"} },
		"loosen 0..8":  func(c *EgressConfig) { c.RequiredLoosen = 9 },
	} {
		e := setup(t)
		withEgress(t, e, mut)
		if _, err := newDaemonFromFile(e.cfgPath, &egressFake{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	e := setup(t)
	withEgress(t, e, nil)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	_ = json.Unmarshal(b, &c)
	c.HealthURL = "https://health.example.net/ok"
	b, _ = json.Marshal(c)
	_ = os.WriteFile(e.cfgPath, b, 0o600)
	if _, err := newDaemonFromFile(e.cfgPath, &egressFake{}); err == nil || !strings.Contains(err.Error(), "does not resolve") {
		t.Fatalf("a fixed name that does not resolve must stop the start: %v", err)
	}
}

func TestFixedOfURL(t *testing.T) {
	lk := func(string) ([]netip.Addr, time.Duration, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, time.Minute, nil
	}
	fx, err := fixedOf("https://cp.example.com:8443/v1", "control plane", lk)
	if err != nil || len(fx) != 2 || fx[0].Port != 8443 || fx[1].Addr.String() != "2001:db8::1" {
		t.Fatalf("%+v %v", fx, err)
	}
	fx, _ = fixedOf("http://10.0.0.1/health", "health", lk)
	if len(fx) != 1 || fx[0].Port != 80 {
		t.Fatalf("%+v", fx)
	}
	if fx, err := fixedOf("", "health", lk); err != nil || fx != nil {
		t.Fatal("empty url: nothing")
	}
	var _ fence.LookupFunc = lookupThrough(nil, false)
	if _, _, err := lookupThrough(nil, false)("a.example.com"); err == nil {
		t.Fatal("no resolver, no answer")
	}
}
