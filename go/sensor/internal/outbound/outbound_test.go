// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/netconn"
)

var t0 = time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
func addr(s string) netip.Addr   { return netip.MustParseAddr(s) }

func TestClassify(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1":       ClassLoopback,
		"::1":             ClassLoopback,
		"10.1.2.3":        ClassInternal,
		"172.31.0.9":      ClassInternal,
		"192.168.10.4":    ClassInternal,
		"169.254.10.10":   ClassInternal,
		"fd12::5":         ClassInternal,
		"169.254.169.254": ClassMetadata,
		"169.254.170.2":   ClassMetadata,
		"fd00:ec2::254":   ClassMetadata,
		"100.100.100.200": ClassMetadata,
		"168.63.129.16":   ClassMetadata,
		"203.0.113.9":     ClassInternet,
		"172.32.0.1":      ClassInternet,
		"::ffff:10.0.0.1": ClassInternal,
	} {
		if got := Classify(addr(in), nil); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if Classify(addr("10.9.9.9"), []netip.Prefix{netip.MustParsePrefix("10.9.9.9/32")}) != ClassMetadata {
		t.Fatal("a provider address the operator adds is metadata")
	}
}

// TestFromConnsKeepsOnlyWhatTheHostOpened: inbound (to a listening port),
// loopback and unknown direction never teach (BK-N200).
func TestFromConnsKeepsOnlyWhatTheHostOpened(t *testing.T) {
	cs := []netconn.Conn{
		{Local: ap("10.0.2.15:80"), Remote: ap("10.0.0.5:4000"), Inode: 1},      // inbound to the web server
		{Local: ap("10.0.2.15:41000"), Remote: ap("10.0.3.7:5432"), Inode: 2},   // the database
		{Local: ap("127.0.0.1:41001"), Remote: ap("127.0.0.1:6379"), Inode: 3},  // loopback
		{Local: ap("10.0.2.15:41002"), Remote: ap("203.0.113.9:443"), Inode: 4}, // an API
	}
	obs := FromConns(cs, map[uint16]bool{80: true}, map[uint64]string{2: "/usr/sbin/php-fpm"})
	if len(obs) != 2 || obs[0].Addr != addr("10.0.3.7") || obs[0].Port != 5432 || obs[0].Exe != "/usr/sbin/php-fpm" || obs[1].Exe != "" {
		t.Fatalf("got %+v", obs)
	}
	if FromConns(cs, nil, nil) != nil {
		t.Fatal("unknown listening ports: no direction, nothing learned")
	}
}

func TestResolvers(t *testing.T) {
	got := Resolvers(strings.NewReader("# x\nsearch example.com\nnameserver 10.0.0.2\nnameserver bogus\nnameserver fe80::1%eth0\noptions ndots:1\n"))
	if len(got) != 2 || got[0] != addr("10.0.0.2") || got[1] != addr("fe80::1") {
		t.Fatalf("got %v", got)
	}
}

func obs(s string, port uint16) Obs { return Obs{Addr: addr(s), Port: port, Proto: "tcp"} }

func find(p []Proposed, a string, port uint16) *Proposed {
	for i := range p {
		if p[i].Addr == a && p[i].Port == port {
			return &p[i]
		}
	}
	return nil
}

// TestLearnedAndEstablished: 3 distinct days make "learned"; first seen 30+
// days ago and seen in the last 30 make "established" (BK-N202); phase
// collect for 30 days, then apply (BK-N201).
func TestLearnedAndEstablished(t *testing.T) {
	l := NewLearner(State{}, nil, []netip.Addr{addr("10.0.0.2")})
	for d := 0; d < 2; d++ {
		l.Observe([]Obs{obs("10.0.3.7", 5432), obs("10.0.3.7", 5432)}, t0.Add(time.Duration(d)*24*time.Hour))
	}
	p := l.Proposal(t0.Add(48 * time.Hour))
	if db := find(p.Dests, "10.0.3.7", 5432); db == nil || db.State != StateCandidate || db.Days != 2 || db.Samples != 4 {
		t.Fatalf("two days: %+v", db)
	}
	if p.Phase != PhaseCollect {
		t.Fatal("collect first")
	}
	l.Observe([]Obs{obs("10.0.3.7", 5432)}, t0.Add(50*time.Hour))
	if db := find(l.Proposal(t0.Add(50*time.Hour)).Dests, "10.0.3.7", 5432); db.State != StateLearned {
		t.Fatalf("three days: %+v", db)
	}
	at := t0.Add(31 * 24 * time.Hour)
	l.Observe([]Obs{obs("10.0.3.7", 5432)}, at)
	p = l.Proposal(at)
	if db := find(p.Dests, "10.0.3.7", 5432); db.State != StateEstablished || db.NeedsName {
		t.Fatalf("31 days: %+v", db)
	}
	if p.Phase != PhaseApply {
		t.Fatal("after 30 days the phase is apply")
	}
}

// TestOnceLongAgoIsNotEstablished: two sightings 31 days apart are not a
// long-used destination.
func TestOnceLongAgoIsNotEstablished(t *testing.T) {
	l := NewLearner(State{}, nil, nil)
	l.Observe([]Obs{obs("10.0.3.9", 22)}, t0)
	l.Observe([]Obs{obs("10.0.3.9", 22)}, t0.Add(31*24*time.Hour))
	if d := find(l.Proposal(t0.Add(31*24*time.Hour)).Dests, "10.0.3.9", 22); d.State != StateCandidate {
		t.Fatalf("got %s", d.State)
	}
}

// TestAlarmPeriodsDoNotTeach: during an open integrity alarm samples go to
// review, never to the learned set (BK-N204, ST-331).
func TestAlarmPeriodsDoNotTeach(t *testing.T) {
	l := NewLearner(State{}, nil, nil)
	l.Alarm(t0, 0)
	if !l.AlarmOpen(t0.Add(6*24*time.Hour)) || l.AlarmOpen(t0.Add(8*24*time.Hour)) {
		t.Fatal("default window is 7 days")
	}
	for d := 0; d < 5; d++ {
		l.Observe([]Obs{obs("198.51.100.66", 4444)}, t0.Add(time.Duration(d)*24*time.Hour))
	}
	p := l.Proposal(t0.Add(5 * 24 * time.Hour))
	if len(p.Dests) != 0 || len(p.Review) != 1 || p.Review[0].Addr != "198.51.100.66" {
		t.Fatalf("got %+v", p)
	}
}

// TestMetadataAndForeignResolverAreAlwaysBlocked (§4): the proposal says so
// and asks no name for them.
func TestMetadataAndForeignResolverAreAlwaysBlocked(t *testing.T) {
	l := NewLearner(State{}, nil, []netip.Addr{addr("10.0.0.2")})
	for d := 0; d < 4; d++ {
		at := t0.Add(time.Duration(d) * 24 * time.Hour)
		l.Observe([]Obs{obs("169.254.169.254", 80), obs("8.8.8.8", 53), obs("10.0.0.2", 53), obs("203.0.113.9", 443)}, at)
	}
	p := l.Proposal(t0.Add(4 * 24 * time.Hour))
	for _, c := range []struct {
		a     string
		port  uint16
		state string
		name  bool
	}{{"169.254.169.254", 80, StateBlocked, false}, {"8.8.8.8", 53, StateBlocked, false}, {"10.0.0.2", 53, StateLearned, false}, {"203.0.113.9", 443, StateLearned, true}} {
		d := find(p.Dests, c.a, c.port)
		if d == nil || d.State != c.state || d.NeedsName != c.name {
			t.Errorf("%s:%d: %+v", c.a, c.port, d)
		}
	}
}

// TestStaleRemovedAndBounded: 90 days unseen is removed (it tightens,
// BK-N205); past the cap new destinations are counted, not kept.
func TestStaleRemovedAndBounded(t *testing.T) {
	l := NewLearner(State{}, nil, nil)
	l.Observe([]Obs{obs("10.0.3.7", 5432)}, t0)
	l.Observe([]Obs{obs("10.0.3.8", 5432)}, t0.Add(91*24*time.Hour))
	p := l.Proposal(t0.Add(91 * 24 * time.Hour))
	if len(p.Dests) != 1 || p.Dests[0].Addr != "10.0.3.8" {
		t.Fatalf("got %+v", p.Dests)
	}
	big := NewLearner(State{}, nil, nil)
	var many []Obs
	for i := 0; i < MaxDests+10; i++ {
		many = append(many, Obs{Addr: netip.MustParseAddr("10.1." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256)), Port: 80, Proto: "tcp"})
	}
	big.Observe(many, t0)
	if len(big.State().Dests) != MaxDests || big.State().Dropped != 10 {
		t.Fatalf("kept %d dropped %d", len(big.State().Dests), big.State().Dropped)
	}
}

func TestExecutablesKeptAndChanged(t *testing.T) {
	l := NewLearner(State{}, nil, nil)
	l.Observe([]Obs{{Addr: addr("10.0.3.7"), Port: 5432, Proto: "tcp", Exe: "/usr/sbin/php-fpm"}}, t0)
	if !l.Changed() || l.Changed() {
		t.Fatal("Changed reports once")
	}
	l.Observe([]Obs{{Addr: addr("10.0.3.7"), Port: 5432, Proto: "tcp", Exe: "/usr/sbin/php-fpm"}}, t0.Add(time.Minute))
	if l.Changed() {
		t.Fatal("same day, same exe: nothing to persist")
	}
	l.Observe([]Obs{{Addr: addr("10.0.3.7"), Port: 5432, Proto: "tcp", Exe: "/usr/bin/perl"}}, t0.Add(2*time.Minute))
	d := find(l.Proposal(t0).Dests, "10.0.3.7", 5432)
	if !l.Changed() || len(d.Exes) != 2 || d.Exes[0] != "/usr/bin/perl" {
		t.Fatalf("got %+v", d)
	}
}

const kernLog = `Nov 30 12:00:01 web1 kernel: [12345.678] possessio-egress-block IN= OUT=eth0 SRC=10.0.2.15 DST=203.0.113.66 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=40000 DPT=4444 WINDOW=29200 RES=0x00 SYN URGP=0 UID=33 GID=33
Nov 30 12:00:02 web1 kernel: [12346.000] possessio-egress-block IN= OUT=eth0 SRC=10.0.2.15 DST=203.0.113.66 LEN=60 PROTO=TCP SPT=40001 DPT=4444 UID=33 GID=33
Nov 30 12:00:03 web1 kernel: possessio-egress-meta IN= OUT=eth0 SRC=10.0.2.15 DST=169.254.169.254 LEN=60 PROTO=TCP SPT=40002 DPT=80
Nov 30 12:00:04 web1 kernel: possessio-egress-dns IN= OUT=eth0 SRC=10.0.2.15 DST=8.8.8.8 LEN=60 PROTO=UDP SPT=5353 DPT=53
Nov 30 12:00:05 web1 kernel: possessio-egress-newint IN= OUT=eth0 SRC=10.0.2.15 DST=10.0.9.9 LEN=60 PROTO=TCP SPT=40003 DPT=445
Nov 30 12:00:06 web1 kernel: possessio-egress-bogus DST=1.2.3.4 PROTO=TCP DPT=1
Nov 30 12:00:07 web1 sshd[1]: Accepted publickey for root
Nov 30 12:00:08 web1 kernel: possessio-egress-block DST=notanaddress PROTO=TCP DPT=1`

// TestBlockedLog: the fence's log lines become counted attempts with kind,
// destination, port and account; other lines are not ours (BK-N217).
func TestBlockedLog(t *testing.T) {
	var b BlockedLog
	n := 0
	for i, line := range strings.Split(kernLog, "\n") {
		if b.Add(line, t0.Add(time.Duration(i)*time.Second)) {
			n++
		}
	}
	got := b.Take()
	if n != 5 || len(got) != 4 {
		t.Fatalf("n=%d %+v", n, got)
	}
	if g := got[0]; g.Kind != KindBlock || g.Dst != "203.0.113.66" || g.Port != 4444 || g.Proto != "tcp" || g.UID != "33" || g.Count != 2 || !g.Last.After(g.First) {
		t.Fatalf("first: %+v", g)
	}
	if len(b.Take()) != 0 {
		t.Fatal("Take clears")
	}
	var full BlockedLog
	for i := 0; i < MaxBlocked+3; i++ {
		full.Add("kernel: possessio-egress-block DST=10.2."+itoa(i/256)+"."+itoa(i%256)+" PROTO=TCP DPT=1", t0)
	}
	if len(full.Take()) != MaxBlocked || full.Dropped != 3 {
		t.Fatal("bounded")
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
