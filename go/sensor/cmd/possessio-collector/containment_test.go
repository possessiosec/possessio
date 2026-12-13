// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/envelope"
)

// host-containment BK-N217, BK-N250, BK-N251: egress attempts, egress plans
// and every heal step reach the console's lines, with alarms.
func TestContainmentEventsAndAlarms(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	for _, c := range []struct {
		payload map[string]interface{}
		want    []string
	}{
		{map[string]interface{}{"event": "egress_blocked", "blocked": []map[string]interface{}{{"kind": "block", "dst": "203.0.113.66", "port": 4444, "proto": "tcp", "uid": "33", "count": 2}}},
			[]string{`"alarm":"egress_blocked"`, `"dst":"203.0.113.66"`, `"uid":"33"`}},
		{map[string]interface{}{"event": "egress_blocked", "blocked": []map[string]interface{}{{"kind": "newint", "dst": "10.0.9.9", "port": 445, "proto": "tcp", "count": 1}}},
			[]string{`"alarm":"egress.new_internal"`}},
		{map[string]interface{}{"event": "egress_learned", "egress": map[string]interface{}{"phase": "collect", "dests": []map[string]interface{}{{"addr": "10.0.3.7"}}}},
			[]string{`"egress_phase":"collect"`, `"egress_dests":1`}},
		{map[string]interface{}{"event": "fence_command", "result": "ok", "action": "simulate", "capability": "egress", "plan_hash": "ab",
			"egress_plan": map[string]interface{}{"would_block": []map[string]interface{}{{"dst": "203.0.113.66", "port": 4444}}, "established_blocked": []string{"tcp 10.0.3.7:5432"}}},
			[]string{`"capability":"egress"`, `"would_block":[{"dst":"203.0.113.66","port":4444}]`, `"established_blocked":["tcp 10.0.3.7:5432"]`}},
		{map[string]interface{}{"event": "rolled_back", "result": "ok", "reason": "health", "capability": "egress"}, []string{`"alarm":"fence_rolled_back"`, `"capability":"egress"`}},
		{map[string]interface{}{"event": "fence_command", "result": "refused", "reason": "established_destination_blocked", "capability": "egress", "seq": 7},
			[]string{`"alarm":"fence_refused"`, `"command_seq":7`, `"reason":"established_destination_blocked"`}},
		{map[string]interface{}{"event": "heal_command", "result": "refused", "reason": "not_enough_signatures", "action": "thaw", "frozen": true},
			[]string{`"alarm":"heal_refused"`, `"frozen":true`}},
		{map[string]interface{}{"event": "heal_cycle", "result": "ok", "frozen": true, "events": []map[string]interface{}{{"root": "/var/www/html", "path": "x.php", "action": "quarantine", "result": "done", "reason": "not_in_list"}}},
			[]string{`"alarm":"heal_acted"`, `"path":"x.php"`}},
		{map[string]interface{}{"event": "heal_command", "result": "ok", "action": "simulate", "seq": 3, "plan_hash": "ab12"},
			[]string{`"plan_hash":"ab12"`, `"command_seq":3`}},
		{map[string]interface{}{"event": "heal_local_thaw", "result": "ok", "reason": "local_thaw"}, []string{`"alarm":"heal_thawed_locally"`}},
		{map[string]interface{}{"event": "heal_quarantine_quota", "result": "ok", "reason": "1000"}, []string{`"alarm":"heal_quota"`}},
	} {
		out.Reset()
		p, _ := json.Marshal(c.payload)
		s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "s1", Seq: 1, Kind: envelope.KindEvent, Payload: p}})
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("want %s in %s", w, out.String())
			}
		}
	}
}

// The good lists are served by hash only; anything else is refused.
func TestHealLists(t *testing.T) {
	dir := t.TempDir()
	sha := strings.Repeat("ab", 32)
	if err := os.WriteFile(filepath.Join(dir, sha+".json"), []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := healLists(dir)
	for path, code := range map[string]int{
		"/v1/heal/lists/" + sha:                      200,
		"/v1/heal/lists/" + strings.Repeat("cd", 32): 404,
		"/v1/heal/lists/../../etc/passwd":            400,
		"/v1/heal/lists/" + strings.ToUpper(sha):     400,
	} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("GET", path, nil))
		if r.Code != code {
			t.Errorf("%s: %d, want %d", path, r.Code, code)
		}
	}
}
