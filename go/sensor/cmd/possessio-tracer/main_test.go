// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/cli"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/learn"
	"possessio/sensor/internal/tail"
)

const javaExe = "/usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java"

type fakeRunner struct {
	calls  [][]string
	status string // auditctl -s output
	fail   map[string]bool
}

func (f *fakeRunner) Run(argv []string) ([]byte, error) {
	f.calls = append(f.calls, argv)
	key := filepath.Base(argv[0]) + " " + strings.Join(argv[1:2], "")
	if f.fail[key] {
		return []byte("syntax error"), errors.New("exit status 1")
	}
	if filepath.Base(argv[0]) == "auditctl" && len(argv) > 1 && argv[1] == "-s" {
		return []byte(f.status), nil
	}
	return nil, nil
}

func (f *fakeRunner) ran(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(filepath.Base(c[0])+" "+strings.Join(c[1:], " "), prefix) {
			return true
		}
	}
	return false
}

type fixture struct {
	root, state string
	cfg         Config
	run         *fakeRunner
	e           env
}

func newFixture(t *testing.T, label string) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{root: root, state: filepath.Join(root, "var/lib/possessio-tracer")}
	mk := func(rel, s string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mk("etc/passwd", "root:x:0:0::/root:/bin/bash\njetty:x:108:113::/var/lib/jetty:/bin/false\n")
	mk("sys/module/apparmor/parameters/enabled", "Y\n")
	mk("proc/2001/status", "Name:\tjava\nPPid:\t1\nUid:\t108\t108\t108\t108\n")
	mk("proc/2001/attr/current", label)
	if err := os.Symlink(javaExe, filepath.Join(root, "proc/2001/exe")); err != nil {
		t.Fatal(err)
	}
	mk("var/log/audit/audit.log", "")
	mk("etc/apparmor.d/tunables/global", "")
	key := filepath.Join(root, "tracer.key")
	if _, err := agent.Keygen(key); err != nil {
		t.Fatal(err)
	}
	f.cfg = Config{TracerID: "web01-tracer", Host: "web01", StateDir: f.state, KeyFile: key,
		Collector:      CollectorConfig{PinSHA256: strings.Repeat("0", 64)},
		Subjects:       []SubjectConfig{{Name: "shop", Exe: javaExe, User: "jetty", Writable: []string{"/var/log/jetty", "/tmp"}}},
		AuditLog:       filepath.Join(root, "var/log/audit/audit.log"),
		AppArmorDir:    filepath.Join(root, "etc/apparmor.d"),
		AuditRulesFile: filepath.Join(root, "etc/audit/rules.d/90-possessio-learn.rules")}
	f.run = &fakeRunner{status: "enabled 1\nfailure 1\nbacklog 0\nlost 0\n", fail: map[string]bool{}}
	f.e = env{host: learn.Host{Root: root}, runner: f.run, euid: func() int { return 0 },
		tools: map[string]string{"apparmor_parser": "/sbin/apparmor_parser", "auditctl": "/sbin/auditctl"},
		now:   func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC) }}
	return f
}

func console() (*cli.Console, *bytes.Buffer) {
	var b bytes.Buffer
	return cli.New(&b), &b
}

// NT-134 (BK-AP01..BK-AP06, BK-AP31): learn-start needs root, writes the
// complain profile and the rules and loads them, says the running process
// waits for a restart, and refuses what would weaken or overwrite.
func TestNT134LearnStart(t *testing.T) {
	f := newFixture(t, "unconfined\n")
	out, buf := console()
	f.e.euid = func() int { return 1000 }
	if learnStart(f.cfg, f.e, false, false, false, out) == nil {
		t.Fatal("ran without root")
	}
	f.e.euid = func() int { return 0 }
	if err := learnStart(f.cfg, f.e, false, false, false, out); err != nil {
		t.Fatal(err)
	}
	prof, err := os.ReadFile(filepath.Join(f.cfg.AppArmorDir, "possessio.shop"))
	if err != nil || !strings.Contains(string(prof), "flags=(complain)") {
		t.Fatalf("%v %s", err, prof)
	}
	rules, err := os.ReadFile(f.cfg.AuditRulesFile)
	if err != nil || !strings.Contains(string(rules), "-F uid=108") {
		t.Fatalf("%v %s", err, rules)
	}
	for _, want := range []string{"auditctl -s", "auditctl -R", "apparmor_parser -r"} {
		if !f.run.ran(want) {
			t.Errorf("did not run %s: %v", want, f.run.calls)
		}
	}
	if !strings.Contains(buf.String(), "never restarts") {
		t.Errorf("pending restart not said:\n%s", buf.String())
	}

	confined := newFixture(t, "/usr/sbin/jetty-profile (enforce)\n")
	if err := learnStart(confined.cfg, confined.e, false, false, false, out); err == nil || !strings.Contains(err.Error(), "BK-AP02") {
		t.Errorf("confined subject: %v", err)
	}
	panics := newFixture(t, "unconfined\n")
	panics.run.status = "enabled 1\nfailure 2\n"
	if err := learnStart(panics.cfg, panics.e, false, false, false, out); err == nil {
		t.Error("failure mode 2 accepted")
	}
	foreign := newFixture(t, "unconfined\n")
	if err := os.MkdirAll(foreign.cfg.AppArmorDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreign.cfg.AppArmorDir, "possessio.shop"), []byte("profile mine {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := learnStart(foreign.cfg, foreign.e, true, false, false, out); err == nil || !strings.Contains(err.Error(), "BK-AP31") {
		t.Errorf("foreign profile overwritten: %v", err)
	}
}

func enforceProfile(extra string) []byte {
	return []byte("# possessio learned profile for subject shop\n#include <tunables/global>\n\nprofile possessio.shop " + javaExe +
		" {\n  #include <abstractions/base>\n  /opt/shop/** r,\n  /var/log/jetty/* w,\n" + extra + "  audit deny /bin/dash x,\n}\n")
}

func outbox(t *testing.T, f *fixture) []map[string]interface{} {
	t.Helper()
	ents, _ := os.ReadDir(filepath.Join(f.state, "outbox"))
	var out []map[string]interface{}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(f.state, "outbox", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]interface{}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func result(m map[string]interface{}) string {
	l, _ := m["learn"].(map[string]interface{})
	s, _ := l["result"].(string)
	return s
}

// NT-135 (BK-AP30..BK-AP33): enforce applies only the file whose hash the
// console showed, after the host's parser accepts it and the administrator
// confirms; a refused or failed load leaves the profile in force; rollback
// restores the learning profile.
func TestNT135EnforceAndRollback(t *testing.T) {
	f := newFixture(t, "possessio.shop (complain)\n")
	out, _ := console()
	if err := learnStart(f.cfg, f.e, true, false, false, out); err != nil {
		t.Fatal(err)
	}
	complain, _ := os.ReadFile(filepath.Join(f.cfg.AppArmorDir, "possessio.shop"))
	dir := t.TempDir()
	good := filepath.Join(dir, "possessio.shop")
	if err := os.WriteFile(good, enforceProfile(""), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(enforceProfile(""))
	hexSum := hex.EncodeToString(sum[:])
	yes := func(string) bool { return true }

	if err := enforce(f.cfg, f.e, "shop", good, strings.Repeat("a", 64), "", yes, out); err == nil {
		t.Fatal("wrong hash applied")
	}
	if ob := outbox(t, f); len(ob) != 1 || result(ob[0]) != "refused" {
		t.Fatalf("refusal not queued: %v", ob)
	}
	bad := filepath.Join(dir, "bad")
	badBody := enforceProfile("  /usr/bin/convert Px,\n")
	if err := os.WriteFile(bad, badBody, 0o600); err != nil {
		t.Fatal(err)
	}
	bs := sha256.Sum256(badBody)
	if err := enforce(f.cfg, f.e, "shop", bad, hex.EncodeToString(bs[:]), "", yes, out); err == nil {
		t.Fatal("profile leaving the subject applied")
	}
	if err := enforce(f.cfg, f.e, "shop", good, hexSum, "", func(string) bool { return false }, out); err == nil {
		t.Fatal("applied without confirmation")
	}
	f.run.fail["apparmor_parser -Q"] = true
	if err := enforce(f.cfg, f.e, "shop", good, hexSum, "", yes, out); err == nil {
		t.Fatal("applied a profile the parser refused")
	}
	if now, _ := os.ReadFile(filepath.Join(f.cfg.AppArmorDir, "possessio.shop")); !bytes.Equal(now, complain) {
		t.Fatal("the profile in force changed after refusals")
	}
	f.run.fail = map[string]bool{}
	if err := enforce(f.cfg, f.e, "shop", good, hexSum, "pilot", yes, out); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(filepath.Join(f.cfg.AppArmorDir, "possessio.shop")); !bytes.Equal(now, enforceProfile("")) {
		t.Fatal("enforce profile not written")
	}
	ob := outbox(t, f)
	if result(ob[len(ob)-1]) != "applied" {
		t.Fatalf("%v", ob)
	}
	if err := rollback(f.cfg, f.e, "shop", out); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(filepath.Join(f.cfg.AppArmorDir, "possessio.shop")); !bytes.Equal(now, complain) {
		t.Fatal("rollback did not restore the learning profile")
	}
}

// NT-136 (BK-AP14, BK-AP20, BK-AP06): the daemon starts at the end of the
// log, seals a shell alert in the same cycle, then the batch and the status.
func TestNT136DaemonAlertsAtOnce(t *testing.T) {
	f := newFixture(t, "possessio.shop (complain)\n")
	if err := os.WriteFile(f.cfg.AuditLog, []byte(`type=AVC msg=audit(1.0:1): apparmor="ALLOWED" operation="exec" profile="possessio.shop" name="/bin/sh" pid=1 comm="java" requested_mask="x"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := newDaemon(f.cfg, f.e)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := agent.LoadKey(f.cfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	lines := `type=AVC msg=audit(1733133600.000:90): apparmor="ALLOWED" operation="exec" profile="possessio.shop" name="/bin/dash" pid=2077 comm="java" requested_mask="x" denied_mask="x" fsuid=108 ouid=0` + "\n" +
		`type=AVC msg=audit(1733133600.100:91): apparmor="ALLOWED" operation="open" profile="possessio.shop" name="/opt/shop/conf/app.properties" pid=2001 comm="java" requested_mask="r" denied_mask="r" fsuid=108 ouid=0` + "\n"
	fh, err := os.OpenFile(f.cfg.AuditLog, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.WriteString(lines); err != nil {
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
	d.tick(f.e.now())
	var kinds []string
	alerts := 0
	for {
		id, w, ok := d.spool.Oldest()
		if !ok {
			break
		}
		env, err := envelope.Open(w, pub)
		if err != nil {
			t.Fatal(err)
		}
		var ev struct {
			Event string `json:"event"`
		}
		_ = json.Unmarshal(env.Payload, &ev)
		kinds = append(kinds, env.Kind+":"+ev.Event)
		if ev.Event == EventAlert {
			alerts++
			if !strings.Contains(string(env.Payload), `"/bin/dash"`) {
				t.Errorf("alert payload %s", env.Payload)
			}
		}
		if err := d.spool.Ack(id); err != nil {
			t.Fatal(err)
		}
	}
	if alerts != 1 {
		t.Fatalf("alerts %d (the line before start must not count): %v", alerts, kinds)
	}
	want := []string{"event:learn_alert", "event:learn_obs", "event:learn_status", "heartbeat:"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("order %v", kinds)
	}
}

// A first run starts at the end of the audit log however large its past is:
// a past longer than one read (tail.MaxPollLines) must not come back as new
// events, nor raise alerts for shells run before learning began.
func TestFirstRunSkipsLargePast(t *testing.T) {
	f := newFixture(t, "possessio.shop (complain)\n")
	var b strings.Builder
	for i := 0; i < 2*tail.MaxPollLines; i++ {
		fmt.Fprintf(&b, `type=AVC msg=audit(1.0:%d): apparmor="ALLOWED" operation="exec" profile="possessio.shop" name="/bin/sh" pid=1 comm="java" requested_mask="x"`+"\n", i+1)
	}
	if err := os.WriteFile(f.cfg.AuditLog, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := newDaemon(f.cfg, f.e)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := agent.LoadKey(f.cfg.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	for i := 0; i < 3; i++ {
		d.tick(f.e.now())
	}
	for {
		id, w, ok := d.spool.Oldest()
		if !ok {
			break
		}
		env, err := envelope.Open(w, pub)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(env.Payload), EventAlert) || strings.Contains(string(env.Payload), "learn_obs") {
			t.Fatalf("the log's past came back as new: %s %.200s", env.Kind, env.Payload)
		}
		if err := d.spool.Ack(id); err != nil {
			t.Fatal(err)
		}
	}
}
