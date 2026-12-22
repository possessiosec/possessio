// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withData(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.o.Layout.Vault = e.dir + "/data/vault"
	e.write("data/vault/init.json", "UNSEAL-SEGREDO", 0o600)
	e.write("data/vault/data/core/_keyring", "ring-1", 0o600)
	e.write("data/vault/data/logical/u1/_key", "transit-1", 0o600)
	e.o.Dump = func() ([]Dump, error) {
		return []Dump{{SQL: []byte("CREATE ROLE possessio_gate;\n")}, {Name: "possessio", SQL: []byte("DEVICES-1\n")}}, nil
	}
	e.o.Trails = []Trail{{Kind: KindAudit, Name: "console-audit", Dir: e.dir + "/data/console/audit"},
		{Kind: KindLogs, Name: "waf-log", Dir: e.dir + "/data/waf", Files: []string{"*.log"}}}
	return e
}

func partOf(st Status, name string) PartStatus { return *part1(&st, name) }

// BK-BKP22, BK-BKP23, BK-BKP24, ST-1140: live data stays on the machine that
// made the copy unless asked, goes back whole on another one, and the
// database passwords follow the database.
func TestLiveData(t *testing.T) {
	e := withData(t)
	rec := e.init()
	r := e.run(ReasonManual)
	if got := strings.Join(r.Made.Parts, " "); got != "config console install vault db" {
		t.Fatalf("parts %q", got)
	}
	b := e.file(r.Made.Name)
	for _, s := range []string{"UNSEAL", "DEVICES", "keyring"} {
		if strings.Contains(string(b), s) {
			t.Errorf("%s is readable in the copy", s)
		}
	}
	e.write("data/vault/data/core/_keyring", "ring-2", 0o600)
	e.write("data/vault/data/logical/u2/_key", "transit-2", 0o600)
	e.write("etc/secrets/postgres-gate-password", "pw-new", 0o400)
	const ring, extra, dbFile = "vault/data/core/_keyring", "vault/data/logical/u2/_key", "config/secrets/postgres-gate-password"
	for _, c := range []struct {
		name    string
		machine string
		data    Data
		back    bool
	}{{"same machine", "m1", DataAuto, false}, {"same machine, asked", "m1", DataRestore, true},
		{"another machine", "m2", DataAuto, true}, {"another machine, refused", "m2", DataKeep, false}} {
		p, err := NewPlan(rec, b, e.o.Layout, c.machine, "0.1.24", false, c.data)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{ring: ActKeep, extra: ActExtra, dbFile: ActKeep, "db/possessio.sql": ActKeep}
		if c.back {
			want = map[string]string{ring: ActChange, extra: ActRemove, dbFile: ActChange, "db/possessio.sql": ActLoad}
		}
		for n, w := range want {
			if got := do(p, n); got != w {
				t.Errorf("%s: %s is %q, want %q", c.name, n, got, w)
			}
		}
		if p.LoadDB != c.back {
			t.Errorf("%s: loads the database: %t", c.name, p.LoadDB)
		}
	}
	p, err := NewPlan(rec, b, e.o.Layout, "m1", "0.1.24", false, DataKeep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Apply(os.Getuid() == 0, nil); err != nil {
		t.Fatal(err)
	}
	if e.read("data/vault/data/core/_keyring") != "ring-2" || e.read("data/vault/data/logical/u2/_key") != "transit-2" {
		t.Fatal("the Vault in use was touched")
	}
	p, err = NewPlan(rec, b, e.o.Layout, "m1", "0.1.24", false, DataRestore)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Apply(os.Getuid() == 0, nil); !errors.Is(err, ErrNeedDatabase) || e.read("etc/secrets/postgres-gate-password") != "pw-new" {
		t.Fatalf("passwords written without the accounts: %v", err)
	}
	db := newFakeDB()
	if _, err := p.Apply(os.Getuid() == 0, db); err != nil {
		t.Fatal(err)
	}
	if db.dbs["possessio"] != "DEVICES-1\n" {
		t.Fatalf("database %q", db.dbs)
	}
	if e.read("data/vault/data/core/_keyring") != "ring-1" || e.read("etc/secrets/postgres-gate-password") != "pw-old-SEGREDO" {
		t.Fatal("the Vault or the password did not go back")
	}
	if _, err := os.Stat(e.dir + "/data/vault/data/logical/u2/_key"); !os.IsNotExist(err) {
		t.Fatal("a file of the other Vault was left behind")
	}
	if _, err := os.Stat(e.dir + "/data/console/db"); !os.IsNotExist(err) {
		t.Fatal("a dump was written as a file")
	}
}

// A Vault that lost its folder comes back on the same machine too: there is
// nothing in use to protect.
func TestLostVaultComesBack(t *testing.T) {
	e := withData(t)
	rec := e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	if err := os.RemoveAll(e.dir + "/data/vault"); err != nil {
		t.Fatal(err)
	}
	p, err := NewPlan(rec, b, e.o.Layout, "m1", "0.1.24", false, DataAuto)
	if err != nil || do(p, "vault/init.json") != ActCreate {
		t.Fatal(err, do(p, "vault/init.json"))
	}
}

// BK-BKP22, BK-BKP25, ST-1141: what makes a copy, and a database that is
// down or too large never costs the configuration.
func TestDatabasePart(t *testing.T) {
	e := withData(t)
	e.init()
	step := func(what string, made bool) Status {
		t.Helper()
		e.now = e.now.Add(time.Hour)
		r := e.run("")
		if (r.Made != nil) != made {
			t.Fatalf("%s: made %v", what, r.Made)
		}
		return r.St
	}
	good := e.o.Dump
	step("the first copy", true)
	step("nothing changed", false)
	e.write("data/vault/data/sys/expire/x", "lease", 0o600)
	step("a Vault lease", false)
	e.write("data/vault/data/logical/u1/_key", "transit-rotated", 0o600)
	step("a Vault key", true)
	e.o.Dump = func() ([]Dump, error) {
		return []Dump{{SQL: []byte("ROLES\n")}, {Name: "possessio", SQL: []byte("DEVICES-2\n")}}, nil
	}
	step("a new device", true)
	e.o.Dump = func() ([]Dump, error) { return nil, errors.New("down") }
	st := step("database down", false)
	if p := partOf(st, PartDB); p.Error != "database" || p.OK.IsZero() || st.Health(e.now) != HealthPart {
		t.Fatalf("%+v %s", p, st.Health(e.now))
	}
	e.write("etc/apps.env", "A=2\n", 0o644)
	step("configuration changed with the database down", true)
	e.o.Dump = func() ([]Dump, error) { return nil, ErrDumpLimit }
	if p := partOf(step("too large", false), PartDB); p.Error != "limit" {
		t.Fatalf("%+v", p)
	}
	e.o.Dump = func() ([]Dump, error) {
		return []Dump{{SQL: []byte("ROLES\n")}, {Name: "../etc", SQL: []byte("x")}}, nil
	}
	if p := partOf(step("hostile name", false), PartDB); p.Error != "database" {
		t.Fatalf("%+v", p)
	}
	e.o.NeedDB = true
	e.with(func(s *Store) {
		if _, err := s.Run(ReasonRestore); err == nil {
			t.Fatal("a copy without the database passed when it was required")
		}
	})
	e.o.NeedDB, e.o.Dump = false, good
	e.o.Settings.Database, e.o.Settings.Vault = false, false
	st = step("turned off", true) // o Vault saiu da cópia
	if partOf(st, PartDB).On || len(st.Items[0].Parts) != 3 {
		t.Fatalf("%+v", st.Items[0])
	}
}

// BK-BKP26, BK-BKP27, ST-1142: the trail and the logs in segments: only what
// is new, through a rotation, and joined again without a hole.
func TestSegments(t *testing.T) {
	e := withData(t)
	rec := e.init()
	add := func(rel, s string) {
		t.Helper()
		root, err := os.OpenRoot(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		f, err := root.OpenFile(rel, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	next := func() Status {
		t.Helper()
		e.now = e.now.Add(time.Hour)
		return e.run("").St
	}
	e.write("data/waf/waf.log", "w1\n", 0o600)
	e.write("data/waf/other.txt", "not a log\n", 0o600)
	st := next()
	if partOf(st, KindAudit).Count != 1 || partOf(st, KindLogs).Count != 1 {
		t.Fatalf("%+v", st.Parts)
	}
	if st = next(); partOf(st, KindAudit).Count != 1 || partOf(st, KindLogs).Count != 1 {
		t.Fatalf("nothing new and a segment was made: %+v", st.Parts)
	}
	add("data/console/audit/000001.jsonl", "trail 2\n")
	add("data/waf/waf.log", "w2\n")
	next()
	add("data/waf/waf.log", "w3\n") // girado antes da próxima execução
	if err := os.Rename(e.dir+"/data/waf/waf.log", e.dir+"/data/waf/waf.log.1"); err != nil {
		t.Fatal(err)
	}
	e.write("data/waf/waf.log", "w4 longer than what was there before\n", 0o600)
	next()
	if fi, err := os.Stat(e.dir + "/data/backup/" + segStateFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(err)
	}

	out := e.dir + "/out"
	x, err := Extract(rec, e.o.Dir, KindLogs, out)
	if err != nil || len(x.Files) != 2 || len(x.Gaps)+len(x.Refused)+x.OtherKey != 0 {
		t.Fatalf("%+v %v", x, err)
	}
	if a, b := e.read("out/"+x.Files[0]), e.read("out/"+x.Files[1]); a != "w1\nw2\nw3\n" || b != "w4 longer than what was there before\n" {
		t.Fatalf("%q %q", a, b)
	}
	if _, err := Extract(rec, e.o.Dir, KindLogs, out); err == nil {
		t.Fatal("wrote over an existing folder")
	}
	x, err = Extract(rec, e.o.Dir, KindAudit, e.dir+"/trail")
	if err != nil || len(x.Files) != 1 || e.read("trail/"+x.Files[0]) != "trail\ntrail 2\n" {
		t.Fatalf("%+v %v", x, err)
	}

	// A lost segment is a gap, an altered one is refused, and a full copy is not a segment.
	segs, _ := filepath.Glob(e.dir + "/data/backup/possessio-audit-*.pbk")
	first, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewPlan(rec, first, e.o.Layout, "m1", "0.1.24", false, DataAuto); !errors.Is(err, ErrSegment) {
		t.Fatalf("a segment was taken for a copy: %v", err)
	}
	first[len(first)/2] ^= 1
	e.write("data/backup/"+filepath.Base(segs[0]), string(first), 0o600)
	x, err = Extract(rec, e.o.Dir, KindAudit, e.dir+"/trail2")
	if err != nil || len(x.Refused) != 1 || len(x.Gaps) != 1 {
		t.Fatalf("%+v %v", x, err)
	}

	// Without the state everything goes again, under another generation.
	if err := os.Remove(e.dir + "/data/backup/" + segStateFile); err != nil {
		t.Fatal(err)
	}
	next()
	x, err = Extract(rec, e.o.Dir, KindAudit, e.dir+"/trail3")
	if err != nil || len(x.Files) != 2 || e.read("trail3/"+x.Files[1]) != "trail\ntrail 2\n" {
		t.Fatalf("%+v %v", x, err)
	}
}

// A file larger than a piece goes in several, in order.
func TestSegmentsOfALargeFile(t *testing.T) {
	e := withData(t)
	rec := e.init()
	big := strings.Repeat("0123456789abcde\n", (segPiece*2+segPiece/2)/16)
	e.write("data/waf/waf.log", big, 0o600)
	st := e.run("").St
	if partOf(st, KindLogs).Count != 3 {
		t.Fatalf("%+v", partOf(st, KindLogs))
	}
	x, err := Extract(rec, e.o.Dir, KindLogs, e.dir+"/out")
	if err != nil || len(x.Files) != 1 || len(x.Gaps) != 0 || e.read("out/"+x.Files[0]) != big {
		t.Fatalf("%+v %v", x, err)
	}
}

// BK-BKP27, BK-BKP28, ST-1143, ST-1144: retention by days and space, never
// all at once, and never a full disk.
func TestSegmentRetentionAndDisk(t *testing.T) {
	e := withData(t)
	e.init()
	put := func(kind string, daysAgo int, size int) {
		e.write("data/backup/"+segName(kind, e.now.AddDate(0, 0, -daysAgo)), strings.Repeat("x", size), 0o600)
	}
	count := func(kind string) int {
		g, _ := filepath.Glob(e.dir + "/data/backup/possessio-" + kind + "-*")
		return len(g)
	}
	put(KindAudit, 401, 10)
	put(KindAudit, 300, 10)
	put(KindLogs, 31, 10)
	for i := range 3 {
		put(KindLogs, 10+i, 30<<20)
	}
	e.o.Settings.LogsMaxMB = 64
	base := count(KindAudit)
	st := e.run("").St
	if got := count(KindAudit); got != base { // sai o de 401 dias, entra o desta execução
		t.Errorf("trail: %d of %d", got, base)
	}
	if got := count(KindLogs); got != 2 { // 31 dias e o mais velho dos três, pelo espaço
		t.Errorf("logs: %d", got)
	}
	if !partOf(st, KindAudit).Oldest.Equal(e.now.AddDate(0, 0, -300)) {
		t.Errorf("oldest %v", partOf(st, KindAudit).Oldest)
	}
	for i := range segPrune + 20 {
		put(KindAudit, 100+i, 1)
	}
	n := count(KindAudit)
	e.now = e.now.AddDate(5, 0, 0) // relógio errado
	e.run("")
	if got := count(KindAudit); got < n-segPrune {
		t.Errorf("a wrong clock dropped %d segments in one run", n-got)
	}

	e.o.Free = func(string) (uint64, error) { return reserve, nil }
	e.write("etc/apps.env", "A=9\n", 0o644)
	before, _ := filepath.Glob(e.dir + "/data/backup/*.pbk")
	e.with(func(s *Store) {
		r, err := s.Run("")
		if !errors.Is(err, errDisk) || r.St.Error != "disk" {
			t.Fatalf("%v %q", err, r.St.Error)
		}
	})
	after, _ := filepath.Glob(e.dir + "/data/backup/*.pbk")
	if len(after) != len(before) {
		t.Error("wrote or deleted with the disk full")
	}
}

// BK-BKP29: each part has a switch and a limit.
func TestPartSettings(t *testing.T) {
	d := Defaults()
	if !d.Database || !d.Vault || !d.Audit || !d.Logs || d.AuditDays != 400 {
		t.Fatalf("%+v", d)
	}
	s, err := ParseSettings("POSSESSIO_BACKUP_DATABASE=off\nPOSSESSIO_BACKUP_VAULT=off\nPOSSESSIO_BACKUP_AUDIT=on\nPOSSESSIO_BACKUP_LOGS=off\n" +
		"POSSESSIO_BACKUP_AUDIT_DAYS=500\nPOSSESSIO_BACKUP_LOGS_DAYS=7\nPOSSESSIO_BACKUP_LOGS_MAX_MB=100\n")
	if err != nil || s.Database || s.Vault || !s.Audit || s.Logs || s.AuditDays != 500 || s.LogsDays != 7 || s.LogsMaxMB != 100 {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []string{"DATABASE=yes", "AUDIT_DAYS=399", "AUDIT_DAYS=3651", "LOGS_DAYS=0", "LOGS_DAYS=3651", "LOGS_MAX_MB=63", "LOGS=1"} {
		if _, err := ParseSettings("POSSESSIO_BACKUP_" + bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// FuzzSegment: a hostile payload is refused, never a crash or a path outside.
func FuzzSegment(f *testing.F) {
	b, err := packSegment(segManifest{V: 1, Kind: KindLogs, Pieces: []Piece{{Path: "waf-log/waf.log", Gen: 1, Size: 1,
		SHA256: "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}}}, [][]byte{[]byte("x")})
	if err != nil {
		f.Fatal(err)
	}
	if _, _, err := unpackSegment(b, KindLogs); err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, d, err := unpackSegment(b, KindLogs)
		if err != nil {
			return
		}
		if len(m.Pieces) != len(d) {
			t.Fatal("pieces and data differ")
		}
		for _, p := range m.Pieces {
			if !filepath.IsLocal(p.Path) {
				t.Fatalf("path %q", p.Path)
			}
		}
	})
}
