// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package collectorlog

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 29, 18, 0, 0, 0, time.UTC)

func at(d time.Duration) string { return t0.Add(d).Format(time.RFC3339) }

func hb(sensor string, seq int, d time.Duration, extra string) string {
	return `{"result":"accepted","sensor":"` + sensor + `","seq":` + itoa(seq) + `,"kind":"heartbeat",` + extra +
		`"host":{"version":"0.1.0","tier":"legacy-linux","os":"linux Ubuntu 16.04.7 LTS","arch":"amd64","dropped":0,"pending":2,"analysis_mode":"host"},"at":"` + at(d) + `"}`
}

func itoa(i int) string { return strconv.Itoa(i) }

func feed(s *Store, lines ...string) {
	for _, l := range lines {
		s.Apply([]byte(l))
	}
}

func TestHostFromHeartbeats(t *testing.T) {
	s := NewStore()
	feed(s, hb("dvwa-16", 1, 0, ""), hb("dvwa-16", 2, time.Minute, ""))
	snap := s.Snapshot(t0.Add(90*time.Second), time.Minute)
	if len(snap.Hosts) != 1 {
		t.Fatalf("hosts %+v", snap.Hosts)
	}
	h := snap.Hosts[0]
	if h.Sensor != "dvwa-16" || h.OS != "linux Ubuntu 16.04.7 LTS" || h.Tier != "legacy-linux" || h.Pending != 2 {
		t.Fatalf("host %+v", h)
	}
	if !h.LastHeartbeat.Equal(t0.Add(time.Minute)) || h.LastSeq != 2 || h.Accepted != 2 {
		t.Fatalf("host %+v", h)
	}
	if h.Chain != ChainVerified || h.Status != StatusOK {
		t.Fatalf("chain %s status %s", h.Chain, h.Status)
	}
}

// BK-N64: five missed heartbeats is silence, computed by the console from
// the last heartbeat, and also taken from the collector's own alarm.
func TestSilence(t *testing.T) {
	s := NewStore()
	feed(s, hb("a", 1, 0, ""), hb("b", 1, 0, ""))
	snap := s.Snapshot(t0.Add(5*time.Minute+time.Second), time.Minute)
	for _, h := range snap.Hosts {
		if h.Status != StatusSilent {
			t.Fatalf("%s: %s", h.Sensor, h.Status)
		}
	}
	feed(s, hb("a", 2, 5*time.Minute+2*time.Second, ""))
	snap = s.Snapshot(t0.Add(5*time.Minute+3*time.Second), time.Minute)
	if snap.Hosts[0].Status != StatusOK || snap.Hosts[1].Status != StatusSilent {
		t.Fatalf("%+v", snap.Hosts)
	}
	feed(s, `{"result":"alarm","alarm":"silence","sensor":"a","at":"`+at(5*time.Minute+4*time.Second)+`"}`)
	snap = s.Snapshot(t0.Add(5*time.Minute+5*time.Second), time.Minute)
	if len(snap.Events) == 0 || snap.Events[0].Alarm != "silence" || snap.Events[0].Sensor != "a" {
		t.Fatalf("events %+v", snap.Events)
	}
}

func TestGapRestartAndEventsAreShown(t *testing.T) {
	s := NewStore()
	feed(s,
		hb("web", 1, 0, ""),
		hb("web", 5, time.Minute, `"alarm":"gap",`),
		`{"result":"accepted","sensor":"web","seq":6,"kind":"event","event":"web_executable_change","path":"upload/img.php","indicators":["eval_decoded_input"],"evaluated_on":"host","at":"`+at(61*time.Second)+`"}`,
	)
	h := s.Snapshot(t0.Add(70*time.Second), time.Minute).Hosts[0]
	if h.Chain != ChainGap || h.Gaps != 1 || h.LastGapSize != 3 || h.Status != StatusAlarm {
		t.Fatalf("host %+v", h)
	}
	ev := s.Snapshot(t0.Add(70*time.Second), time.Minute).Events
	if len(ev) != 2 || ev[0].Event != "web_executable_change" || ev[0].Path != "upload/img.php" || ev[0].Indicators[0] != "eval_decoded_input" {
		t.Fatalf("events %+v", ev)
	}
	feed(s, hb("web", 1, 2*time.Minute, `"alarm":"restart",`))
	h = s.Snapshot(t0.Add(2*time.Minute), time.Minute).Hosts[0]
	if h.Chain != ChainRestarted || h.Restarts != 1 || h.LastSeq != 1 {
		t.Fatalf("after restart %+v", h)
	}
}

// A refused envelope only claims a sensor id: it is counted under a host the
// collector already accepted from, and never creates a host (ST-372).
func TestRefusalsNeverCreateHosts(t *testing.T) {
	s := NewStore()
	feed(s, hb("web", 1, 0, ""))
	for i := 0; i < 50; i++ {
		feed(s, `{"result":"refused","reason":"envelope: unknown_sensor","claimed_sensor":"fake-`+itoa(i)+`","at":"`+at(time.Second)+`"}`)
	}
	feed(s, `{"result":"refused","reason":"envelope: fork","claimed_sensor":"web","at":"`+at(2*time.Second)+`"}`,
		`{"result":"refused","reason":"envelope: malformed","at":"`+at(3*time.Second)+`"}`)
	snap := s.Snapshot(t0.Add(3*time.Second), time.Minute)
	if len(snap.Hosts) != 1 {
		t.Fatalf("refusals created hosts: %d", len(snap.Hosts))
	}
	h := snap.Hosts[0]
	if h.ClaimedRefusals != 1 || h.LastRefusal != "envelope: fork" || h.Status != StatusAlarm {
		t.Fatalf("host %+v", h)
	}
	if snap.UnattributedRefusals != 51 {
		t.Fatalf("unattributed %d", snap.UnattributedRefusals)
	}
	if !snap.Events[0].Claimed {
		t.Fatal("refusal event must be marked as claimed")
	}
}

func TestBadLinesAreCountedNotTrusted(t *testing.T) {
	s := NewStore()
	feed(s, "not json", `{"result":"accepted"}`, `{"result":"accepted","sensor":"`+strings.Repeat("x", 300)+`","seq":1,"kind":"heartbeat","at":"`+at(0)+`"}`,
		`{"result":"accepted","sensor":"ok","seq":1,"kind":"heartbeat","at":"yesterday"}`)
	snap := s.Snapshot(t0, time.Minute)
	if snap.Lines != 4 || snap.BadLines != 4 || len(snap.Hosts) != 0 {
		t.Fatalf("%+v", snap)
	}
}

func TestEventsAreBoundedNewestFirst(t *testing.T) {
	s := NewStore()
	feed(s, hb("w", 1, 0, ""))
	for i := 0; i < MaxEvents+20; i++ {
		feed(s, `{"result":"accepted","sensor":"w","seq":2,"kind":"event","event":"e`+itoa(i%1000)+`","at":"`+at(time.Duration(i)*time.Second)+`"}`)
	}
	ev := s.Snapshot(t0, time.Minute).Events
	if len(ev) != MaxEvents || ev[0].Event != "e"+itoa((MaxEvents+19)%1000) {
		t.Fatalf("len %d first %+v", len(ev), ev[0])
	}
}

// The tailer follows the file the collector writes: appends, its own rotation
// to FILE.1 (nothing between the last poll and the rotation is lost) and a
// truncation.
func TestTailerFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "collector.jsonl")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	raw := func(name, s string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Clean(name), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		must(err)
		_, err = f.WriteString(s)
		must(err)
		must(f.Close())
	}
	write := func(name string, lines ...string) {
		t.Helper()
		raw(name, strings.Join(lines, "\n")+"\n")
	}
	write(p+".1", hb("old", 1, 0, ""))
	write(p, hb("a", 1, 0, ""))
	s := NewStore()
	tl := NewTailer(p, s)
	if err := tl.Poll(); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Snapshot(t0, time.Minute).Hosts); n != 2 {
		t.Fatalf("start must read FILE.1 then FILE: %d hosts", n)
	}
	write(p, hb("a", 2, time.Second, ""))
	raw(p, `{"result":"accepted","sensor":"a","seq":3,"kind":"heartbeat",`) // half a line
	must(tl.Poll())
	write(p, `"at":"`+at(2*time.Second)+`"}`)
	must(os.Rename(p, p+".1"))
	write(p, hb("b", 1, 3*time.Second, ""))
	if err := tl.Poll(); err != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot(t0.Add(3*time.Second), time.Minute)
	var a *Host
	for i := range snap.Hosts {
		if snap.Hosts[i].Sensor == "a" {
			a = &snap.Hosts[i]
		}
	}
	if len(snap.Hosts) != 3 || a == nil || a.LastSeq != 3 {
		t.Fatalf("after rotation %+v", snap.Hosts)
	}
	must(os.Truncate(p, 0)) // logrotate copytruncate: the tailer sees the file shrink, then grow again
	must(tl.Poll())
	write(p, hb("c", 1, 4*time.Second, ""))
	must(tl.Poll())
	if n := len(s.Snapshot(t0, time.Minute).Hosts); n != 4 {
		t.Fatalf("after truncation %d hosts", n)
	}
	if st := tl.Status(); !st.Readable || st.Path != p {
		t.Fatalf("status %+v", st)
	}
	must(os.Remove(p))
	if err := tl.Poll(); err == nil {
		t.Fatal("poll of a missing file reported no error")
	}
	if tl.Status().Readable {
		t.Fatal("missing file reported readable")
	}
}

func fenceLine(seq int, d time.Duration, body string) string {
	return `{"result":"accepted","sensor":"web","seq":` + itoa(seq) + `,"kind":"event",` + body + `,"at":"` + at(d) + `"}`
}

// The fence screen follows each order the fence reports: simulate, apply,
// confirm, remove, and the rollbacks, refusals and drift it raises alone.
func TestFenceStateFollowsReports(t *testing.T) {
	s := NewStore()
	feed(s, hb("web", 1, 0, ""),
		fenceLine(2, time.Second, `"event":"start","fence_result":"ok","port":8080`),
		fenceLine(3, 2*time.Second, `"event":"fence_command","fence_result":"ok","action":"simulate","port":8080,"command_seq":7,"plan_hash":"b41e09c2","would_block":["10.20.4.17"],"allowed_source_seen":true`))
	f := s.Snapshot(t0.Add(3*time.Second), time.Minute).Hosts[0]
	if len(f.Fence) != 1 || f.Fence[0].Port != 8080 || f.Fence[0].State != FencePlanned || f.Fence[0].PlanHash != "b41e09c2" ||
		f.Fence[0].WouldBlock[0] != "10.20.4.17" || !f.Fence[0].AllowedSourceSeen || f.LastCommandSeq != 7 || f.FenceStarted.IsZero() {
		t.Fatalf("after simulate %+v / %+v", f, f.Fence)
	}
	steps := []struct {
		line, state string
	}{
		{`"event":"fence_command","fence_result":"ok","action":"apply","port":8080,"command_seq":8,"plan_hash":"b41e09c2"`, FenceAwaitingConfirm},
		{`"event":"fence_command","fence_result":"refused","alarm":"fence_refused","reason":"replay","port":8080`, FenceAwaitingConfirm},
		{`"event":"fence_command","fence_result":"ok","action":"confirm","port":8080,"command_seq":9`, FenceInForce},
		{`"event":"drift_reapplied","alarm":"fence_drift","port":8080`, FenceInForce},
		{`"event":"fence_command","fence_result":"ok","action":"remove","port":8080,"command_seq":10`, FenceNone},
		{`"event":"fence_command","fence_result":"ok","action":"apply","port":8080,"command_seq":11`, FenceAwaitingConfirm},
		{`"event":"rolled_back","alarm":"fence_rolled_back","reason":"confirm_window_closed","port":8080`, FenceNone},
	}
	for i, st := range steps {
		feed(s, fenceLine(4+i, time.Duration(4+i)*time.Second, st.line))
		fp := s.Snapshot(t0.Add(20*time.Second), time.Minute).Hosts[0].Fence[0]
		if fp.State != st.state {
			t.Fatalf("step %d: state %s, want %s (%+v)", i, fp.State, st.state, fp)
		}
	}
	h := s.Snapshot(t0.Add(20*time.Second), time.Minute).Hosts[0]
	if h.LastCommandSeq != 11 || h.Fence[0].LastReason != "confirm_window_closed" || h.Fence[0].Refusals != 1 {
		t.Fatalf("host %+v fence %+v", h, h.Fence[0])
	}
	ev := s.Snapshot(t0.Add(20*time.Second), time.Minute).Events
	if ev[0].Alarm != "fence_rolled_back" || ev[len(ev)-1].Event != "start" {
		t.Fatalf("events %+v", ev)
	}
}

func TestFencePolicyKept(t *testing.T) {
	s := NewStore()
	feed(s, hb("web", 1, 0, ""),
		fenceLine(2, time.Second, `"event":"policy","policy":{"host":"web","ports":[8080],"required_apply":2,"confirm_seconds":300,"operators":[{"id":"ana","sha256":"ab12"},{"id":"bruno","sha256":"cd34"}]}`))
	h := s.Snapshot(t0.Add(2*time.Second), time.Minute).Hosts[0]
	p := h.FencePolicy
	if p == nil || p.RequiredApply != 2 || len(p.Operators) != 2 || p.Operators[1].ID != "bruno" || !p.At.Equal(t0.Add(time.Second)) || p.Ports[0] != 8080 {
		t.Fatalf("policy %+v", p)
	}
}

func TestFlowsKept(t *testing.T) {
	s := NewStore()
	feed(s, hb("web", 1, 0, ""),
		fenceLine(2, time.Second, `"event":"flows","flows":[{"dir":"in","local":"10.0.2.15","peer":"10.0.0.5","port":80,"proto":"tcp","count":3},{"dir":"out","local":"10.0.2.15","peer":"10.0.3.9","port":3306,"proto":"tcp","count":1}]`))
	h := s.Snapshot(t0.Add(2*time.Second), time.Minute).Hosts[0]
	if len(h.Flows) != 2 || h.Flows[0].Peer != "10.0.0.5" || h.Flows[1].Port != 3306 || !h.FlowsAt.Equal(t0.Add(time.Second)) {
		t.Fatalf("%+v", h.Flows)
	}
	feed(s, fenceLine(3, 2*time.Second, `"event":"flows","flows":[]`))
	if h := s.Snapshot(t0.Add(3*time.Second), time.Minute).Hosts[0]; len(h.Flows) != 0 {
		t.Fatalf("latest snapshot replaces: %+v", h.Flows)
	}
	ev := s.Snapshot(t0.Add(3*time.Second), time.Minute).Events
	for _, e := range ev {
		if e.Event == "flows" {
			t.Fatal("flows snapshots must not flood the event list")
		}
	}
}
