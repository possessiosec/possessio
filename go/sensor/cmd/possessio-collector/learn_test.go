// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"possessio/sensor/internal/collector"
	"possessio/sensor/internal/envelope"
)

// NT-137 (BK-AP24, BK-AP20, BK-AP07): the tracer's events reach the
// console's lines, bounded, with the alarms of a shell, a lost level and a
// refused enforce; a page of items fits the console's line limit.
func TestNT137LearnLines(t *testing.T) {
	var out bytes.Buffer
	s := &jsonSink{w: &out}
	items := []map[string]interface{}{}
	for i := 0; i < 300; i++ {
		items = append(items, map[string]interface{}{"cat": "file", "key": "/" + strings.Repeat("x", 400), "access": "r", "source": "apparmor", "first": 1, "last": 2, "count": 3})
	}
	for _, c := range []struct {
		payload map[string]interface{}
		want    []string
		not     []string
	}{
		{map[string]interface{}{"event": "learn_alert", "learn": map[string]interface{}{"alert": map[string]interface{}{"subject": "shop", "kind": "shell_exec", "exe": "/bin/dash", "parent": "/usr/bin/java", "source": "auditd", "mode": "learning", "at": 5}}},
			[]string{`"alarm":"learn.shell_exec"`, `"exe":"/bin/dash"`}, nil},
		{map[string]interface{}{"event": "learn_obs", "learn": map[string]interface{}{"subject": "shop", "items": items, "dropped": 2}},
			[]string{`"alarm":"learn.dropped"`, `"subject":"shop"`}, nil},
		{map[string]interface{}{"event": "learn_status", "learn": map[string]interface{}{"host": "web01", "levels": map[string]string{"apparmor": "enabled", "audit_log": "silent_1h"},
			"subjects": []map[string]interface{}{{"name": "shop", "state": "learning", "procs": 1}}}},
			[]string{`"alarm":"learn.level_lost"`, `"state":"learning"`}, nil},
		{map[string]interface{}{"event": "learn_status", "learn": map[string]interface{}{"host": "web01", "levels": map[string]string{"apparmor": "enabled", "audit_log": "ok"}}},
			nil, []string{`"alarm"`}},
		{map[string]interface{}{"event": "learn_enforce", "learn": map[string]interface{}{"subject": "shop", "sha256": "ab", "result": "refused", "reason": "hash_mismatch"}},
			[]string{`"alarm":"learn.enforce_refused"`, `"reason":"hash_mismatch"`}, nil},
		{map[string]interface{}{"event": "learn_enforce", "learn": map[string]interface{}{"subject": "shop", "sha256": "ab", "result": "applied", "by": "local_root"}},
			[]string{`"result":"applied"`}, []string{`"alarm"`}},
	} {
		out.Reset()
		p, _ := json.Marshal(c.payload)
		s.Accepted(collector.Result{Envelope: envelope.Envelope{Sensor: "web01-tracer", Seq: 1, Kind: envelope.KindEvent, Payload: p}})
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("want %s in %.300s", w, out.String())
			}
		}
		for _, w := range c.not {
			if strings.Contains(out.String(), w) {
				t.Errorf("unexpected %s in %.300s", w, out.String())
			}
		}
		if out.Len() > 64<<10 {
			t.Errorf("line of %d bytes exceeds the console's 64 KiB", out.Len())
		}
	}
}
