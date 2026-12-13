// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/netconn"
	"possessio/sensor/internal/outbound"
)

func withEgressLearning(t *testing.T, e env, eg *EgressConfig) {
	t.Helper()
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.Egress = eg
	b, _ = json.Marshal(c)
	if err := os.WriteFile(e.cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := filepath.Join(e.base, "resolv.conf")
	if err := os.WriteFile(rc, []byte("nameserver 10.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := ResolvConf
	ResolvConf = rc
	t.Cleanup(func() { ResolvConf = old })
}

func egressEvents(t *testing.T, s *sink) (learned []outbound.Proposal, blocked [][]outbound.Blocked) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.got {
		var p EventPayload
		if r.Envelope.Kind != envelope.KindEvent || json.Unmarshal(r.Envelope.Payload, &p) != nil {
			continue
		}
		switch p.Event {
		case EventEgressLearned:
			learned = append(learned, *p.Egress)
		case EventEgressBlocked:
			blocked = append(blocked, p.Blocked)
		}
	}
	return
}

// TestEgressLearningEndToEnd (BK-N200, BK-N204, BK-N217, NT-90 on the
// sensor's side): outbound connections become the learned set shipped at
// start and once a day; the fence's log lines become counted attempts; an
// executable change in the web root sends later samples to review; the
// state survives a restart.
func TestEgressLearningEndToEnd(t *testing.T) {
	e := setup(t)
	withEgressLearning(t, e, &EgressConfig{Learn: true})
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	conns := []netconn.Conn{
		{Local: netip.MustParseAddrPort("10.0.2.15:80"), Remote: netip.MustParseAddrPort("10.0.0.5:5001"), Inode: 1},
		{Local: netip.MustParseAddrPort("10.0.2.15:52000"), Remote: netip.MustParseAddrPort("10.0.3.9:3306"), Inode: 2},
	}
	a.conns = func() ([]netconn.Conn, error) { return conns, nil }
	a.listen = func() (map[uint16]bool, error) { return map[uint16]bool{80: true}, nil }
	a.owners = func(want map[uint64]bool) map[uint64]string {
		if want[1] {
			t.Error("the owner of an inbound socket is not looked up")
		}
		return map[uint64]string{2: "/usr/sbin/php-fpm"}
	}
	t0 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	if err := a.Once(t0); err != nil {
		t.Fatal(err)
	}
	learned, _ := egressEvents(t, e.sink)
	if len(learned) != 1 || len(learned[0].Dests) != 1 || learned[0].Dests[0].Addr != "10.0.3.9" || learned[0].Dests[0].Exes[0] != "/usr/sbin/php-fpm" || learned[0].Phase != outbound.PhaseCollect {
		t.Fatalf("learned %+v", learned)
	}
	// The fence's log line in the access log (FirewallLogs empty: every log).
	f, _ := os.OpenFile(e.logFile, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("Nov  1 10:01:00 web1 kernel: possessio-egress-block IN= OUT=eth0 SRC=10.0.2.15 DST=203.0.113.66 LEN=60 PROTO=TCP SPT=40000 DPT=4444 UID=33\n")
	_ = f.Close()
	if err := a.Cycle(t0.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	learned, blocked := egressEvents(t, e.sink)
	if len(learned) != 1 {
		t.Fatal("the learned set goes once a day")
	}
	if len(blocked) != 1 || blocked[0][0].Dst != "203.0.113.66" || blocked[0][0].UID != "33" {
		t.Fatalf("blocked %+v", blocked)
	}
	// A web shell appears: the period is no longer clean.
	if err := os.WriteFile(filepath.Join(e.root, "x.php"), []byte(`<?php system($_GET['c']);`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Once(t0.Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	conns = append(conns, netconn.Conn{Local: netip.MustParseAddrPort("10.0.2.15:52001"), Remote: netip.MustParseAddrPort("198.51.100.66:443"), Inode: 3})
	if err := a.Cycle(t0.Add(25*time.Hour), false); err != nil {
		t.Fatal(err)
	}
	learned, _ = egressEvents(t, e.sink)
	last := learned[len(learned)-1]
	if len(learned) != 2 || len(last.Dests) != 1 || len(last.Review) != 2 {
		t.Fatalf("after the alarm: %+v", last)
	}
	// Restart: the state is read back.
	b, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil {
		t.Fatal(err)
	}
	if st := b.learner.State(); len(st.Dests) != 1 || len(st.Review) != 2 || st.AlarmUntil.IsZero() {
		t.Fatalf("restored %+v", st)
	}
}

func TestEgressLearningConfig(t *testing.T) {
	e := setup(t)
	withEgressLearning(t, e, &EgressConfig{Learn: true, AlarmOpenDays: 31})
	if _, err := Load(e.cfgPath, "0.1.0", "modern"); err == nil {
		t.Fatal("alarm_open_days above 30 accepted")
	}
	withEgressLearning(t, e, &EgressConfig{Learn: false})
	a, err := Load(e.cfgPath, "0.1.0", "modern")
	if err != nil || a.learner != nil {
		t.Fatalf("learning off: %v", err)
	}
}
