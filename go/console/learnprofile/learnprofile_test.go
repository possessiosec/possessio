// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package learnprofile

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

func raw(v interface{}) json.RawMessage { b, _ := json.Marshal(v); return b }

func status(state string) json.RawMessage {
	return raw(map[string]interface{}{"host": "web01", "levels": map[string]string{"apparmor": "enabled", "audit_log": "ok"},
		"subjects": []map[string]interface{}{{"name": "shop", "exe": "/usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java", "uid": 108, "state": state}},
		"routines": []map[string]string{{"subject": "shop", "source": "/etc/crontab", "schedule": "0 3 1 * *", "command": "/opt/shop/bin/close-month --all"}}})
}

func obs(items ...map[string]interface{}) json.RawMessage {
	return raw(map[string]interface{}{"subject": "shop", "items": items})
}

func item(cat, key, access, flag string) map[string]interface{} {
	return map[string]interface{}{"cat": cat, "key": key, "access": access, "source": "apparmor", "flag": flag, "first": 1, "last": 2, "count": 1}
}

func learned(t *testing.T) (*Store, uint64) {
	t.Helper()
	s := NewStore()
	seq := uint64(0)
	next := func() uint64 { seq++; return seq }
	s.Apply("web01-tracer", "learn_status", next(), true, status("pending_restart"), t0)
	s.Apply("web01-tracer", "learn_status", next(), false, status("learning"), t0.Add(time.Hour))
	s.Apply("web01-tracer", "learn_obs", next(), false, obs(
		item("file", "/opt/shop/conf/app.properties", "r", ""),
		item("file", "/var/log/jetty/2026_10_01.request.log", "w", ""),
		item("file", "/var/log/jetty/2026_10_02.request.log", "wa", ""),
		item("cap", "net_bind_service", "", ""),
		item("net", "inet stream", "", ""),
		item("exec", "/usr/bin/convert", "x", ""),
		item("exec", "/bin/dash", "x", "shell"),
		item("file", "/var/lib/jetty/webapps/ROOT/cmd.jsp", "w", "exec_written"),
	), t0.Add(2*time.Hour))
	s.Apply("web01-tracer", "learn_alert", next(), false, raw(map[string]interface{}{"alert": map[string]interface{}{"subject": "shop", "kind": "shell_exec", "exe": "/bin/dash", "source": "auditd"}}), t0.Add(3*time.Hour))
	return s, seq
}

// NT-138 (BK-AP15..BK-AP18, BK-AP23): readiness needs the window in complain,
// quiet days, the scheduled jobs seen, and a person's decision on every
// flagged item and strong alert; the window starts only once the process runs
// in the complain profile.
func TestNT138Readiness(t *testing.T) {
	s, seq := learned(t)
	sub := s.Get("web01-tracer", "shop")
	if !sub.LearningSince.Equal(t0.Add(time.Hour)) {
		t.Fatalf("learning since %v (pending_restart must not count)", sub.LearningSince)
	}
	r := Evaluate(sub, Decisions{}, Policy{}, t0.Add(20*24*time.Hour))
	failed := map[string]bool{}
	for _, c := range r.Readiness.Checks {
		if !c.OK {
			failed[c.ID] = true
		}
	}
	for _, id := range []string{"window", "routines", "decisions", "alerts"} {
		if !failed[id] {
			t.Errorf("%s should fail: %+v", id, r.Readiness.Checks)
		}
	}
	if r.Readiness.Ready {
		t.Fatal("ready too early")
	}
	s.Apply("web01-tracer", "learn_obs", seq+1, false, obs(item("exec", "/opt/shop/bin/close-month", "x", "")), t0.Add(10*24*time.Hour))
	dec := Decisions{
		DecisionKey("web01-tracer", "shop", "exec", "/bin/dash"):                           {Include: false, Reason: "Struts probe, not the application", By: "ana"},
		DecisionKey("web01-tracer", "shop", "file", "/var/lib/jetty/webapps/ROOT/cmd.jsp"): {Include: false, Reason: "web shell", By: "ana"},
	}
	r = Evaluate(s.Get("web01-tracer", "shop"), dec, Policy{}, t0.Add(40*24*time.Hour))
	if !r.Readiness.Ready {
		t.Fatalf("not ready: %+v", r.Readiness.Checks)
	}
	if strings.Contains(r.Profile, "cmd.jsp") || !strings.Contains(r.Profile, "audit deny /bin/dash x,") {
		t.Fatalf("denied items leaked into the profile:\n%s", r.Profile)
	}
}

// NT-139 (BK-AP25..BK-AP28): the profile is positive, generalizes dated log
// names, keeps exec as ix, and passes the same checks the tracer applies.
func TestNT139ProfileText(t *testing.T) {
	s, _ := learned(t)
	r := Evaluate(s.Get("web01-tracer", "shop"), Decisions{}, Policy{}, t0.Add(40*24*time.Hour))
	for _, want := range []string{
		"profile possessio.shop /usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java {",
		"  capability net_bind_service,",
		"  network inet stream,",
		"  /opt/shop/conf/app.properties r,",
		"  /var/log/jetty/*.request.log wa,",
		"  /usr/bin/convert rix,",
		"  audit deny /bin/sh x,",
	} {
		if !strings.Contains(r.Profile, want) {
			t.Errorf("missing %q in\n%s", want, r.Profile)
		}
	}
	if strings.Contains(r.Profile, "complain") || strings.Contains(r.Profile, "Px") || strings.Contains(r.Profile, "ux") {
		t.Fatal("profile not positive")
	}
	if len(r.SHA256) != 64 || !strings.HasPrefix(r.Profile, "# possessio learned profile") {
		t.Fatal("header or hash")
	}
	if c := Command(s.Get("web01-tracer", "shop"), r.SHA256, ""); !strings.Contains(c, "--sha256 "+r.SHA256) || !strings.Contains(c, "rollback") {
		t.Fatal(c)
	}
}

// NT-140 (BK-AP26, BK-N82): hostile keys never become rules; many files in
// one directory collapse; names outside the profile grammar are refused.
func TestNT140HostileAndCollapse(t *testing.T) {
	s := NewStore()
	s.Apply("t", "learn_status", 1, true, status("learning"), t0)
	var items []map[string]interface{}
	for i := 0; i < 60; i++ {
		items = append(items, item("file", fmt.Sprintf("/var/lib/jetty/cache/c%02d.bin", i), "r", ""))
	}
	items = append(items, item("file", "/opt/x,\n  /** rwx", "r", ""), item("file", "/opt/{a,b}", "r", ""), item("exec", "/tmp/a b\"c", "x", ""),
		item("cap", "sys_admin,\n  /** rw", "", ""), item("net", "inet stream, /** rw", "", ""))
	s.Apply("t", "learn_obs", 2, false, obs(items...), t0)
	r := Evaluate(s.Get("t", "shop"), Decisions{}, Policy{}, t0)
	if strings.Contains(r.Profile, "/** rw") || strings.Contains(r.Profile, "{a,b}") || strings.Contains(r.Profile, `"c`) {
		t.Fatalf("hostile key in profile:\n%s", r.Profile)
	}
	if !strings.Contains(r.Profile, "  /var/lib/jetty/cache/* r,") {
		t.Fatalf("no collapse:\n%s", r.Profile)
	}
	bad := NewStore()
	bad.Apply("t", "learn_status", 1, true, raw(map[string]interface{}{"subjects": []map[string]interface{}{{"name": "x y", "state": "learning"}}}), t0)
	if r := Evaluate(bad.Get("t", "x y"), Decisions{}, Policy{}, t0); r.Profile != "" || r.Readiness.Ready {
		t.Fatal("invalid name built a profile")
	}
}

// NT-141 (BK-AP29): the store survives a console restart and a replay of
// the collector's log does not count twice; a tracer restart resets the order.
func TestNT141SaveLoadReplay(t *testing.T) {
	s, seq := learned(t)
	p := filepath.Join(t.TempDir(), "learn-state.json")
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore()
	if err := s2.Load(p); err != nil {
		t.Fatal(err)
	}
	before := s2.Get("web01-tracer", "shop").Items["file\x00/opt/shop/conf/app.properties"].Count
	s2.Apply("web01-tracer", "learn_obs", seq, false, obs(item("file", "/opt/shop/conf/app.properties", "r", "")), t0)
	if got := s2.Get("web01-tracer", "shop").Items["file\x00/opt/shop/conf/app.properties"].Count; got != before {
		t.Fatalf("replayed line counted: %d → %d", before, got)
	}
	s2.Apply("web01-tracer", "learn_obs", 1, true, obs(item("file", "/opt/shop/conf/app.properties", "r", "")), t0)
	if got := s2.Get("web01-tracer", "shop").Items["file\x00/opt/shop/conf/app.properties"].Count; got != before+1 {
		t.Fatalf("after restart: %d", got)
	}
}

// NT-142 (BK-AP32), console half: the profile of the reference learning is
// kept as testdata; the tracer's test checks the same file with the check it
// runs before applying (go/sensor/internal/learn, TestNT142ConsoleProfileAccepted).
func TestNT142GoldenProfile(t *testing.T) {
	s, _ := learned(t)
	r := Evaluate(s.Get("web01-tracer", "shop"), Decisions{}, Policy{}, t0.Add(40*24*time.Hour))
	golden := filepath.Join("testdata", "shop.profile")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(r.Profile), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, err := fs.ReadFile(os.DirFS("testdata"), "shop.profile")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != r.Profile {
		t.Fatalf("profile changed; review and run with UPDATE_GOLDEN=1\n%s", r.Profile)
	}
}

// NT-139 (BK-AP03, BK-AP32), continued: the same learning gives the same
// bytes at any time, so the hash on screen stays valid; a subject attached by
// its unit gets a profile with no path attachment, as the tracer requires.
func TestNT139StableAndUnit(t *testing.T) {
	s, seq := learned(t)
	a := Evaluate(s.Get("web01-tracer", "shop"), Decisions{}, Policy{}, t0.Add(40*24*time.Hour))
	b := Evaluate(s.Get("web01-tracer", "shop"), Decisions{}, Policy{}, t0.Add(41*24*time.Hour+time.Minute))
	if a.SHA256 != b.SHA256 {
		t.Fatal("the profile changes with the clock")
	}
	st := map[string]interface{}{}
	_ = json.Unmarshal(status("learning"), &st)
	st["subjects"].([]interface{})[0].(map[string]interface{})["attach"] = "unit"
	s.Apply("web01-tracer", "learn_status", seq+1, false, raw(st), t0.Add(5*time.Hour))
	u := Evaluate(s.Get("web01-tracer", "shop"), Decisions{}, Policy{}, t0.Add(40*24*time.Hour))
	if !strings.Contains(u.Profile, "\nprofile possessio.shop {\n") {
		t.Fatalf("unit subject attached by path:\n%s", u.Profile)
	}
}
