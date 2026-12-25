// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type env struct {
	t   *testing.T
	dir string
	now time.Time
	o   Options
}

func newEnv(t *testing.T) *env {
	t.Helper()
	d := t.TempDir()
	e := &env{t: t, dir: d, now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	e.o = Options{Layout: Layout{Config: d + "/etc", Console: d + "/data/console", Install: d + "/install"}, KeyDir: d + "/etc/backup",
		Dir: d + "/data/backup", RecoveryOut: d + "/recovery.key", Machine: "m1", Version: "0.1.24", Settings: Defaults(), Group: -1,
		Now: func() time.Time { return e.now }}
	e.write("etc/apps.env", "POSSESSIO_APPS=1\n", 0o644)
	e.write("etc/host.env", "POSSESSIO_LSM=apparmor\n", 0o644)
	e.write("etc/secrets/postgres-gate-password", "pw-old-SEGREDO", 0o400)
	e.write("etc/secrets/redis-gate-password", "redis-old", 0o400)
	e.write("etc/seccomp/envoy.json", "{}", 0o644)
	e.write("data/console/operators.json", `{"version":1,"operators":[{"name":"ana","credentials":[{"id":"AA","sign_count":1,"last_used":"2026-12-01T00:00:00Z"}]}]}`, 0o600)
	e.write("data/console/audit/000001.jsonl", "trail\n", 0o600)
	e.write("data/console/sessions.json", `{"version":1,"sessions":[]}`, 0o600)
	e.write("install/answers.env", "A=1\n", 0o600)
	return e
}

func (e *env) write(rel, s string, mode fs.FileMode) {
	e.t.Helper()
	p := filepath.Join(e.dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		e.t.Fatal(err)
	}
	_ = os.Remove(p)
	root, err := os.OpenRoot(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(rel, []byte(s), mode); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) read(rel string) string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, filepath.Clean(rel)))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *env) with(f func(*Store)) {
	e.t.Helper()
	s, err := Open(e.o)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	f(s)
}

func (e *env) init() *Recovery {
	e.t.Helper()
	e.with(func(s *Store) {
		if made, err := s.Init(false); err != nil || !made {
			e.t.Fatal(made, err)
		}
	})
	r, err := ParseRecovery(e.read("recovery.key"))
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) run(reason string) Result {
	e.t.Helper()
	var r Result
	e.with(func(s *Store) {
		var err error
		if r, err = s.Run(reason); err != nil {
			e.t.Fatal(err)
		}
	})
	return r
}

func (e *env) file(name string) []byte { return []byte(e.read("data/backup/" + name)) }

func do(p *Plan, name string) string {
	for _, a := range p.Actions {
		if a.Path == name {
			return a.Do
		}
	}
	return ""
}

// BK-BKP01, BKP02, BKP10: what goes in, what stays out, and a full round trip.
func TestBackupAndRestore(t *testing.T) {
	e := newEnv(t)
	rec := e.init()
	r := e.run(ReasonManual)
	if r.Made == nil || r.Made.Files != 6 {
		t.Fatalf("made %+v", r.Made)
	}
	e.write("etc/apps.env", "broken\n", 0o644)
	e.write("etc/new.env", "x\n", 0o644)
	e.write("etc/secrets/postgres-gate-password", "pw-new", 0o400)
	e.write("etc/secrets/redis-gate-password", "redis-new", 0o400)
	if err := os.Remove(e.dir + "/data/console/operators.json"); err != nil {
		t.Fatal(err)
	}
	p, err := NewPlan(rec, e.file(r.Made.Name), e.o.Layout, "m1", "0.1.24", false, DataAuto)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"config/apps.env": ActChange, "config/host.env": ActSame, "console/operators.json": ActCreate,
		"config/secrets/postgres-gate-password": ActKeep, "config/secrets/redis-gate-password": ActChange, "config/new.env": ActExtra,
		"config/seccomp/envoy.json": "", "console/audit/000001.jsonl": "", "console/sessions.json": "", "config/backup/server.keys": ""} {
		if got := do(p, name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if e.read("etc/apps.env") != "broken\n" {
		t.Fatal("a plan wrote something")
	}
	if _, err := p.Apply(os.Getuid() == 0, nil); err != nil {
		t.Fatal(err)
	}
	if e.read("etc/apps.env") != "POSSESSIO_APPS=1\n" || !strings.Contains(e.read("data/console/operators.json"), "ana") || e.read("etc/secrets/redis-gate-password") != "redis-old" {
		t.Error("not restored")
	}
	if e.read("etc/secrets/postgres-gate-password") != "pw-new" || e.read("etc/new.env") != "x\n" || e.read("data/console/audit/000001.jsonl") != "trail\n" {
		t.Error("a restore touched what it must keep")
	}
	fi, _ := os.Stat(e.dir + "/etc/secrets/redis-gate-password")
	if fi.Mode().Perm() != 0o400 {
		t.Errorf("mode %v", fi.Mode())
	}
	left, _ := filepath.Glob(e.dir + "/etc/*/.*.tmp")
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// BK-BKP12: on another machine the machine's own description stays.
func TestRestoreOnAnotherMachine(t *testing.T) {
	e := newEnv(t)
	rec := e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	e.write("etc/host.env", "POSSESSIO_LSM=selinux\n", 0o644)
	p, err := NewPlan(rec, b, e.o.Layout, "m2", "0.1.24", false, DataAuto)
	if err != nil {
		t.Fatal(err)
	}
	if p.SameMachine || do(p, "config/host.env") != ActKeep {
		t.Errorf("host.env: %s", do(p, "config/host.env"))
	}
	p, err = NewPlan(rec, b, e.o.Layout, "m1", "0.1.24", false, DataAuto)
	if err != nil || do(p, "config/host.env") != ActChange {
		t.Errorf("same machine: %v", err)
	}
	if _, err := NewPlan(rec, b, e.o.Layout, "m1", "0.2.0", false, DataAuto); !errors.Is(err, ErrVersion) {
		t.Errorf("other version accepted: %v", err)
	}
	if _, err := NewPlan(rec, b, e.o.Layout, "m1", "0.2.0", true, DataAuto); err != nil {
		t.Errorf("explicit other version refused: %v", err)
	}
	// An empty server: everything is created, folders included, bound files too.
	n := Layout{Config: e.dir + "/n/etc", Console: e.dir + "/n/console", Install: e.dir + "/n/install"}
	p, err = NewPlan(rec, b, n, "m3", "0.1.24", false, DataAuto)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := p.Apply(os.Getuid() == 0, nil); err != nil || k != 6 {
		t.Fatal(k, err)
	}
	if e.read("n/etc/secrets/postgres-gate-password") != "pw-old-SEGREDO" {
		t.Error("missing credential not created")
	}
}

// ST-1130, BK-BKP03: nothing readable in the file, and the server's own half does not open it.
func TestCopyIsOpaque(t *testing.T) {
	e := newEnv(t)
	e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	for _, s := range []string{"SEGREDO", "POSSESSIO_APPS", "apps.env", "ana", "secrets", "m1"} {
		if bytes.Contains(b[len(magic)+4:], []byte(s)) && s != "m1" {
			t.Errorf("%q readable", s)
		}
	}
	other, err := kem().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := open(&Recovery{priv: other}, b); !errors.Is(err, ErrWrongKey) {
		t.Errorf("another key: %v", err)
	}
	fi, _ := os.Stat(e.dir + "/recovery.key")
	if fi.Mode().Perm() != 0o400 {
		t.Errorf("recovery key mode %v", fi.Mode())
	}
}

// ST-1131, BK-BKP04: any changed, cut or added byte refuses, and so does a copy sealed by somebody else to the same key.
func TestTamperedCopyRefused(t *testing.T) {
	e := newEnv(t)
	rec := e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	step := len(b)/200 + 1
	for i := 0; i < len(b); i += step {
		c := bytes.Clone(b)
		c[i] ^= 1
		if _, err := NewPlan(rec, c, e.o.Layout, "m1", "0.1.24", true, DataAuto); err == nil {
			t.Fatalf("byte %d changed and accepted", i)
		}
	}
	for _, c := range [][]byte{b[:len(b)-1], append(bytes.Clone(b), 0), b[:40], nil} {
		if _, err := NewPlan(rec, c, e.o.Layout, "m1", "0.1.24", true, DataAuto); err == nil {
			t.Fatal("cut or longer copy accepted")
		}
	}
	mine, err := LoadKeys(e.o.KeyDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := CreateKeys(e.dir+"/evil", false, func(*Recovery) error { return nil }); err != nil {
		t.Fatal(err)
	}
	evil, _ := LoadKeys(e.dir + "/evil")
	snap, err := collect(e.o.Layout, "m1", nil)
	if err != nil {
		t.Fatal(err)
	}
	pay, _ := snap.pack()
	forged, err := seal(&Keys{pub: mine.pub, sign: evil.sign}, Header{Version: "0.1.24"}, pay)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewPlan(rec, forged, e.o.Layout, "m1", "0.1.24", false, DataAuto); !errors.Is(err, ErrSignature) {
		t.Errorf("forged copy: %v", err)
	}
}

// ST-1132, BK-BKP11: a signed copy still cannot write outside the known folders.
func TestHostilePathsRefused(t *testing.T) {
	e := newEnv(t)
	for _, name := range []string{"config/../../x", "/etc/passwd", "config//x", "config/.", "config", "other/x", "config/backup/server.keys", "console/audit/1", "config/a/../b", "config/a\x00b"} {
		s := &snapshot{Manifest: Manifest{V: 1, Entries: []Entry{{Path: name, Dir: true, Mode: 0o755}}}}
		p, err := s.pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unpack(e.o.Layout, p); !errors.Is(err, ErrFormat) {
			t.Errorf("%q accepted: %v", name, err)
		}
	}
	// A link in place of a folder does not take the write elsewhere.
	rec := e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	if err := os.RemoveAll(e.dir + "/etc/secrets"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.dir+"/outside", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(e.dir+"/outside", e.dir+"/etc/secrets"); err != nil {
		t.Fatal(err)
	}
	if p, err := NewPlan(rec, b, e.o.Layout, "m1", "0.1.24", false, DataAuto); err == nil {
		if _, err := p.Apply(false, nil); err == nil {
			t.Error("restored through a link")
		}
	}
	if l, _ := os.ReadDir(e.dir + "/outside"); len(l) != 0 {
		t.Error("written outside")
	}
}

// ST-1133, BK-BKP02: a link planted in the console's folder is not followed, and says so.
func TestLinksAreNotFollowed(t *testing.T) {
	e := newEnv(t)
	e.write("shadow", "root:HASH", 0o600)
	if err := os.Symlink(e.dir+"/shadow", e.dir+"/data/console/setup.json"); err != nil {
		t.Fatal(err)
	}
	s, err := collect(e.o.Layout, "m1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.data["console/setup.json"]; ok || len(s.Skipped) != 1 || s.Skipped[0] != (Skip{"console/setup.json", "link"}) {
		t.Errorf("skipped %+v", s.Skipped)
	}
}

// BK-BKP05: the hourly run copies on a change or after the interval, and a sign-in is not a change.
func TestScheduledRun(t *testing.T) {
	e := newEnv(t)
	e.init()
	if r := e.run(""); r.Made == nil || r.Made.Reason != ReasonChange {
		t.Fatalf("first run %+v", r.Made)
	}
	e.now = e.now.Add(time.Hour)
	e.write("data/console/operators.json", strings.Replace(strings.Replace(e.read("data/console/operators.json"), `"sign_count":1`, `"sign_count":9`, 1), "2026-12-01", "2026-12-20", 1), 0o600)
	e.write("data/console/learn-state.json", "{}", 0o600)
	r := e.run("")
	if r.Made != nil {
		t.Fatal("sign-in taken as a change")
	}
	if !r.St.Checked.Equal(e.now) || r.St.Health(e.now) != HealthKey {
		t.Errorf("status %+v", r.St)
	}
	e.write("etc/apps.env", "POSSESSIO_APPS=2\n", 0o644)
	if r := e.run(""); r.Made == nil || r.Made.Reason != ReasonChange {
		t.Fatal("change not copied")
	}
	e.now = e.now.Add(24 * time.Hour)
	if r := e.run(""); r.Made == nil || r.Made.Reason != ReasonDaily {
		t.Fatalf("daily %+v", r.Made)
	}
	if n := len(e.run("").St.Items); n != 3 {
		t.Errorf("%d items", n)
	}
	// Two copies in the same second keep both.
	a, b := e.run(ReasonManual), e.run(ReasonManual)
	if a.Made.Name == b.Made.Name || len(b.St.Items) != 5 {
		t.Error("a copy was overwritten")
	}
}

// BK-BKP06, ST-1135: rotation keeps recent, daily and monthly, whatever the clock says.
func TestKeep(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	var ts []time.Time
	for h := range 24 * 500 {
		ts = append(ts, now.Add(-time.Duration(h)*time.Hour))
	}
	count := func(k []bool) (n int) {
		for _, x := range k {
			if x {
				n++
			}
		}
		return
	}
	k := Keep(ts, now, Defaults())
	if n := count(k); n < 24+28+10 || n > 24+31+13 {
		t.Errorf("%d kept", n)
	}
	for i := range 24 {
		if !k[i] {
			t.Fatal("a recent copy was dropped")
		}
	}
	if n := count(Keep(ts, now.AddDate(20, 0, 0), Defaults())); n != 24 {
		t.Errorf("clock 20 years ahead: %d kept", n)
	}
	if n := count(Keep(ts[:2], now.AddDate(-5, 0, 0), Defaults())); n != 2 {
		t.Errorf("clock behind: %d kept", n)
	}
}

// BK-BKP07: failures show, never delete, and end when the next run is good.
func TestFailuresShow(t *testing.T) {
	e := newEnv(t)
	e.with(func(s *Store) {
		r, err := s.Run("")
		if !errors.Is(err, ErrNoKeys) || r.St.Error != "keys" || r.St.Health(e.now) != HealthFailed {
			t.Errorf("no keys: %v %+v", err, r.St)
		}
	})
	e.init()
	e.run("")
	e.o.SettingsErr = errors.New("x")
	e.with(func(s *Store) {
		if r, err := s.Run(ReasonManual); err == nil || r.St.Error != "settings" || len(r.St.Items) != 2 {
			t.Errorf("settings: %v %+v", err, r.St)
		}
	})
	e.o.SettingsErr = nil
	st := e.run("").St
	if st.Health(e.now) != HealthKey || st.Error != "" {
		t.Errorf("not recovered: %+v", st)
	}
	if st.Health(e.now.Add(4*time.Hour)) != HealthStale {
		t.Error("a stopped timer is not reported")
	}
	if (Status{V: 1, Checked: e.now}).Health(e.now) != HealthNever {
		t.Error("never")
	}
	e.with(func(*Store) {
		if _, err := Open(e.o); !errors.Is(err, ErrBusy) {
			t.Errorf("second run: %v", err)
		}
	})
}

// BK-BKP08, ST-1134: the recovery key leaves the server only when the operator proves to have it.
func TestRecoveryKey(t *testing.T) {
	e := newEnv(t)
	r := e.init()
	line := r.String()
	spaced := "# note\n" + strings.ToLower(line[:60]) + " \r\n  " + line[60:] + "\n"
	if q, err := ParseRecovery(spaced); err != nil || q.String() != line {
		t.Errorf("printed copy: %v", err)
	}
	for _, bad := range []string{"", line[:len(line)-3], strings.Replace(line, line[40:42], "77", 1) + "", "POSSESSIO-RECOVERY-1-"} {
		if bad == line {
			continue
		}
		if _, err := ParseRecovery(bad); !errors.Is(err, ErrRecoveryKey) {
			t.Errorf("%.20q accepted: %v", bad, err)
		}
	}
	var other string
	if err := CreateKeys(e.dir+"/o", false, func(r *Recovery) error { other = r.String(); return nil }); err != nil {
		t.Fatal(err)
	}
	e.with(func(s *Store) {
		if err := s.KeySaved(other); !errors.Is(err, ErrWrongKey) {
			t.Errorf("another key: %v", err)
		}
		if made, err := s.Init(false); made || err != nil {
			t.Error("init replaced the keys", err)
		}
		if _, err := s.Init(true); err == nil {
			t.Error("new keys over a recovery key still on the server")
		}
		if err := s.KeySaved(line); err != nil {
			t.Error(err)
		}
	})
	if _, err := os.Stat(e.dir + "/recovery.key"); !errors.Is(err, fs.ErrNotExist) {
		t.Error("recovery key still on the server")
	}
	if st := e.run("").St; st.KeyOnServer || st.Health(e.now) != HealthOK || st.KeyID != r.ID() {
		t.Errorf("%+v", st)
	}
	// New keys: new copy at once, the older one still opens with the older key.
	old := e.run("").St.Items[0].Name
	e.with(func(s *Store) {
		if made, err := s.Init(true); err != nil || !made {
			t.Fatal(err)
		}
	})
	n := e.run("")
	if n.Made == nil || n.Made.KeyID == r.ID() {
		t.Error("no copy with the new key")
	}
	if _, _, err := open(r, e.file(old)); err != nil {
		t.Error(err)
	}
	if _, _, err := open(r, e.file(n.Made.Name)); !errors.Is(err, ErrWrongKey) {
		t.Error(err)
	}
	if err := CreateKeys(e.dir+"/p", false, func(*Recovery) error { return errors.New("full disk") }); err == nil {
		t.Error("keys in use without a saved recovery key")
	}
	if _, err := LoadKeys(e.dir + "/p"); !errors.Is(err, ErrNoKeys) {
		t.Error(err)
	}
}

// BK-BKP09, ST-1136: the second folder must be another disk, and mirrors the same rotation.
func TestSecondFolder(t *testing.T) {
	e := newEnv(t)
	e.init()
	e.o.Settings.CopyDir = e.dir + "/nas"
	if st := e.run("").St; st.Copy.Error != "missing" || !st.Failed.IsZero() {
		t.Errorf("missing: %+v", st.Copy)
	}
	if err := os.Mkdir(e.dir+"/nas", 0o750); err != nil {
		t.Fatal(err)
	}
	if st := e.run("").St; st.Copy.Error != "same_disk" || len(st.Items) != 1 {
		t.Errorf("same disk: %+v", st.Copy)
	}
	e.o.Settings.Recent, e.o.Settings.Daily, e.o.Settings.Monthly = 3, 0, 0
	for range 5 {
		e.now = e.now.Add(time.Hour)
		e.run(ReasonManual)
	}
	e.with(func(s *Store) {
		items := s.readStatus().Items
		if c := s.mirrorTo(e.now, items); c != "" || len(items) != 3 {
			t.Fatal(c, len(items))
		}
		for _, i := range items {
			if e.read("nas/"+i.Name) != string(e.file(i.Name)) {
				t.Error("copy differs")
			}
		}
	})
}

func TestSettings(t *testing.T) {
	s, err := ParseSettings("# x\nPOSSESSIO_BACKUP_EVERY_HOURS=12\nPOSSESSIO_BACKUP_KEEP_DAILY=7\nPOSSESSIO_BACKUP_COPY_DIR=/mnt/nas\n")
	if err != nil || s.EveryHours != 12 || s.Daily != 7 || s.Recent != 24 || s.CopyDir != "/mnt/nas" {
		t.Error(s, err)
	}
	for _, bad := range []string{"X=1", "POSSESSIO_BACKUP_KEEP_RECENT=0", "POSSESSIO_BACKUP_KEEP_RECENT=a", "POSSESSIO_BACKUP_EVERY_HOURS=999",
		"POSSESSIO_BACKUP_COPY_DIR=nas", "POSSESSIO_BACKUP_COPY_DIR=/a/../b", "POSSESSIO_BACKUP_KEEP_DAILY=1\nPOSSESSIO_BACKUP_KEEP_DAILY=2", "junk"} {
		if s, err := ParseSettings(bad); err == nil || s != Defaults() {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, n := range []string{"possessio-config-20261221T120000Z.pbk", "possessio-config-20261321T120000Z.pbk", "../x", "possessio-config-20261221T120000Z.pbk/.."} {
		if _, ok := ValidName(n); ok != (n == "possessio-config-20261221T120000Z.pbk") {
			t.Errorf("name %q: %v", n, ok)
		}
	}
}

func FuzzOpenNeverPanics(f *testing.F) {
	f.Add([]byte(magic + "\x00\x00\x00\x02{}"))
	f.Add([]byte(nil))
	k, err := kem().GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	r := &Recovery{priv: k}
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, _, err := open(r, b); err == nil {
			t.Error("opened")
		}
		_, _ = readHeader(bytes.NewReader(b))
		_, _ = unpack(Layout{Config: "/c", Console: "/d", Install: "/i"}, b)
		_, _ = ParseRecovery(string(b))
	})
}
