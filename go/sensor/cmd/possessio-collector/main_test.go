// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/fence"
)

func TestEventContentIsEvaluatedAndNotLogged(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	p, _ := json.Marshal(map[string]interface{}{"event": "web_executable_change", "path": "shell.php", "content": []byte(`<?php system($_GET['c']);`)})
	s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 7, Kind: envelope.KindEvent, Payload: p}})
	line := out.String()
	if !strings.Contains(line, "exec_fed_by_request") || strings.Contains(line, "system(") {
		t.Fatalf("got %s", line)
	}
}

func TestKeysFile(t *testing.T) {
	v, err := loadKeys(strings.NewReader(`{"s1":"MCowBQYDK2VwAyEA"}`))
	if err == nil || v != nil {
		t.Fatal("accepted a key of the wrong size")
	}
}

// BK-N57: every fallback to mode A raises an alarm in the collector.
func TestModeChangeRaisesAlarmAndHostIndicatorsPass(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	p, _ := json.Marshal(map[string]interface{}{"event": "analysis_mode_change", "from": "host", "to": "collector", "reason": "time_budget"})
	s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 8, Kind: envelope.KindEvent, Payload: p}})
	if !strings.Contains(out.String(), `"alarm":"analysis_mode_change"`) || !strings.Contains(out.String(), "time_budget") {
		t.Fatalf("got %s", out.String())
	}
	out.Reset()
	p, _ = json.Marshal(map[string]interface{}{"event": "web_executable_change", "path": "x.php", "indicators": []string{"known_web_shell_marker"}})
	s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 9, Kind: envelope.KindEvent, Payload: p}})
	if !strings.Contains(out.String(), "known_web_shell_marker") || !strings.Contains(out.String(), `"evaluated_on":"host"`) {
		t.Fatalf("got %s", out.String())
	}
}

// BK-N103, BK-N118, BK-N121: bypass findings and fence rollbacks, refusals
// and break-glass clears are alarms.
func TestBypassAndFenceAlarms(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	for _, c := range []struct {
		payload map[string]interface{}
		alarm   string
	}{
		// BK-N50, BK-N204: a new or changed executable in a document root is an integrity alarm, not only an event.
		{map[string]interface{}{"event": "web_executable_change", "path": "shell.php", "indicators": []string{"exec_fed_by_request"}}, `"alarm":"web_executable_change"`},
		{map[string]interface{}{"event": "bypass_detected", "bypass": []map[string]interface{}{{"remote": "203.0.113.7", "port": 80, "source": "connection", "count": 1}}}, `"alarm":"bypass"`},
		{map[string]interface{}{"event": "rolled_back", "result": "ok", "reason": "health", "port": 80}, `"alarm":"fence_rolled_back"`},
		{map[string]interface{}{"event": "fence_command", "result": "refused", "reason": "bad_signature"}, `"alarm":"fence_refused"`},
		{map[string]interface{}{"event": "cleared", "result": "ok", "reason": "local_clear", "port": 80}, `"alarm":"fence_cleared"`},
		{map[string]interface{}{"event": "drift_reapplied", "result": "ok", "port": 80}, `"alarm":"fence_drift"`},
	} {
		out.Reset()
		p, _ := json.Marshal(c.payload)
		s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 1, Kind: envelope.KindEvent, Payload: p}})
		if !strings.Contains(out.String(), c.alarm) {
			t.Errorf("want %s in %s", c.alarm, out.String())
		}
	}
	if !strings.Contains(out.String(), `"port":80`) {
		t.Fatalf("fence port missing: %s", out.String())
	}
	// and only those: a fence start or an executable change outside the alarm list stays an event
	for _, payload := range []map[string]interface{}{
		{"event": "start", "result": "ok", "port": 80},
		{"event": "fence_command", "result": "ok", "action": "simulate"},
		{"event": "web_executable_changed", "path": "x.php", "indicators": []string{"exec_fed_by_request"}},
	} {
		out.Reset()
		p, _ := json.Marshal(payload)
		s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 1, Kind: envelope.KindEvent, Payload: p}})
		if strings.Contains(out.String(), `"alarm"`) {
			t.Errorf("alarm without cause: %s", out.String())
		}
	}
}

// BK-N124: the reference queue hands a host only its commands after the
// sequence it already executed; the fence verifies everything itself.
func TestFenceQueue(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "web-01"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, seq := range []uint64{1, 2, 3} {
		w, _ := fence.Sign(fence.Command{V: 1, ID: fmt.Sprint(seq), Host: "web-01", Seq: seq, Action: "simulate"}, nil, "ana", priv)
		if err := os.WriteFile(filepath.Join(dir, "web-01", fmt.Sprintf("%04d.json", seq)), w, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "web-01", "junk.json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := fenceQueue(dir)
	get := func(q string) *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("GET", "/v1/fence/commands?"+q, nil))
		return r
	}
	r := get("host=web-01&after=1")
	var got []json.RawMessage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &got) != nil || len(got) != 2 {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if r := get("host=web-01&after=3"); r.Code != 204 {
		t.Fatalf("nothing new: %d", r.Code)
	}
	if r := get("host=../etc&after=0"); r.Code != 400 {
		t.Fatalf("path in host: %d", r.Code)
	}
	if r := get("host=web-02&after=0"); r.Code != 204 {
		t.Fatalf("unknown host: %d", r.Code)
	}
}

// The console shows what each server runs: heartbeat metadata is logged, with
// every sensor-supplied string capped (BK-N82, ST-371).
func TestHeartbeatMetadataLogged(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	p, _ := json.Marshal(map[string]interface{}{"version": "0.1.0", "tier": "legacy-linux", "os": "linux " + strings.Repeat("x", 500),
		"arch": "amd64", "binary_sha256": "ab", "config_sha256": "cd", "dropped": 0, "pending": 3, "analysis_mode": "host"})
	s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 2, Kind: envelope.KindHeartbeat, Payload: p}})
	var line struct {
		Kind string `json:"kind"`
		Host struct {
			Version, Tier, OS, Arch, AnalysisMode string
			Pending                               int
		} `json:"host"`
	}
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	h := line.Host
	if line.Kind != "heartbeat" || h.Version != "0.1.0" || h.Tier != "legacy-linux" || h.Arch != "amd64" || h.Pending != 3 {
		t.Fatalf("got %s", out.String())
	}
	if len(h.OS) > maxField {
		t.Fatalf("os not capped: %d", len(h.OS))
	}
}

func TestRefusedLineCarriesClaimedSensor(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	s.Refused(&collector.Refusal{Claimed: "s9", Err: &envelope.Error{Reason: "fork"}})
	if !strings.Contains(out.String(), `"claimed_sensor":"s9"`) || !strings.Contains(out.String(), `"reason":"envelope: fork"`) {
		t.Fatalf("got %s", out.String())
	}
}

// -out appends to a file only the collector's user can read and write (0600), synced
// line by line, and survives rotation: past max bytes it moves to FILE.1 and
// starts over; Reopen (SIGHUP) picks up a file moved away by logrotate.
func TestOutFileAppendsRotatesAndReopens(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "collector.jsonl")
	o, err := openOut(p, 200)
	if err != nil {
		t.Fatal(err)
	}
	s := &jsonSink{w: o}
	for i := 0; i < 2; i++ {
		s.emit(map[string]interface{}{"result": "alarm", "n": i})
	}
	if b, _ := os.ReadFile(filepath.Clean(p)); strings.Count(string(b), "\n") != 2 {
		t.Fatalf("got %q", b)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	for i := 0; i < 5; i++ {
		s.emit(map[string]interface{}{"result": "alarm", "pad": strings.Repeat("x", 60)})
	}
	if _, err := os.Stat(p + ".1"); err != nil {
		t.Fatalf("no rotation: %v", err)
	}
	if st, _ := os.Stat(p); st.Size() > 200 {
		t.Fatalf("current file %d bytes", st.Size())
	}
	if err := os.Rename(p, filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := o.Reopen(); err != nil {
		t.Fatal(err)
	}
	s.emit(map[string]interface{}{"result": "alarm", "after": "reopen"})
	if b, _ := os.ReadFile(filepath.Clean(p)); !strings.Contains(string(b), "reopen") {
		t.Fatalf("reopen did not create a new file: %q", b)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
}

// The console needs the fence command sequence to propose the next one.
func TestFenceCommandSequenceLogged(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	p, _ := json.Marshal(map[string]interface{}{"event": "fence_command", "result": "ok", "action": "simulate", "seq": 41, "port": 8080,
		"plan_hash": "ab", "plan": map[string]interface{}{"would_block": []string{"10.20.4.17"}, "allowed_source_seen": true}})
	s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 3, Kind: envelope.KindEvent, Payload: p}})
	for _, want := range []string{`"command_seq":41`, `"seq":3`, `"would_block":["10.20.4.17"]`, `"action":"simulate"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("want %s in %s", want, out.String())
		}
	}
}

// The fence's policy summary reaches the console, capped.
func TestFencePolicyLogged(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	p, _ := json.Marshal(map[string]interface{}{"event": "policy", "result": "ok", "policy": map[string]interface{}{"host": "web", "ports": []int{8080},
		"required_apply": 2, "confirm_seconds": 300, "operators": []map[string]string{{"id": "ana", "sha256": "ab"}, {"id": strings.Repeat("z", 400), "sha256": "cd"}}}})
	s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 4, Kind: envelope.KindEvent, Payload: p}})
	var line struct {
		Policy struct {
			RequiredApply int                   `json:"required_apply"`
			Operators     []struct{ ID string } `json:"operators"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	if line.Policy.RequiredApply != 2 || len(line.Policy.Operators) != 2 || line.Policy.Operators[0].ID != "ana" || len(line.Policy.Operators[1].ID) > maxField {
		t.Fatalf("got %s", out.String())
	}
}

// -chain-state: heads saved after each accept (0600) and loaded back.
func TestChainStatePersisted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "chains.json")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := collector.NewVerifier()
	v.Register("s1", pub)
	var out bytes.Buffer
	ps := &persistSink{Sink: &jsonSink{w: &out}, v: v, path: p, errw: &out}
	s := envelope.NewSealer("s1", priv, 0, "")
	for i := 0; i < 2; i++ {
		w, _ := s.Seal(envelope.KindHeartbeat, nil, time.Now())
		r, err := v.Accept(w, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		ps.Accepted(r)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v", err)
	}
	h, err := loadHeads(p)
	if err != nil || h["s1"].Seq != 2 {
		t.Fatalf("heads %+v %v", h, err)
	}
	if h, err := loadHeads(filepath.Join(t.TempDir(), "none.json")); err != nil || len(h) != 0 {
		t.Fatalf("missing file: %v %v", h, err)
	}
}

func TestFlowsLogged(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	p, _ := json.Marshal(map[string]interface{}{"event": "flows", "flows": []map[string]interface{}{{"dir": "in", "local": "10.0.2.15", "peer": "10.0.0.5", "port": 80, "proto": "tcp", "count": 3}}})
	s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 5, Kind: envelope.KindEvent, Payload: p}})
	if !strings.Contains(out.String(), `"flows":[{"count":3,"dir":"in","local":"10.0.2.15","peer":"10.0.0.5","port":80,"proto":"tcp"}]`) {
		t.Fatalf("got %s", out.String())
	}
}

// An approved key is registered in the verifier and persisted in -keys.
func TestKeyStoreRegistersAndPersists(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keys.json")
	pub0, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := saveKeys(p, map[string]string{"old": base64.StdEncoding.EncodeToString(pub0)}); err != nil {
		t.Fatal(err)
	}
	v := collector.NewVerifier()
	ks := &keyStore{path: p, v: v}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := ks.register("web-01", pub); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(filepath.Clean(p))
	m, err := loadKeys(f)
	_ = f.Close()
	if err != nil || len(m) != 2 || !bytes.Equal(m["web-01"], pub) {
		t.Fatalf("keys %v %v", m, err)
	}
	w, _ := envelope.NewSealer("web-01", priv, 0, "").Seal(envelope.KindHeartbeat, nil, time.Now())
	if _, err := v.Accept(w, time.Now()); err != nil {
		t.Fatalf("verifier did not learn the key: %v", err)
	}
}
