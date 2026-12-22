// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fakeDB is a database server in memory; dbs[""] holds the accounts.
type fakeDB struct {
	dbs    map[string]string
	refuse func(d Dump, n int) bool // n counts the loads
	noDrop bool
	loads  int
	roles  map[string]bool // accounts created by Load, minus the ones dropped
}

var (
	fakeCreate = regexp.MustCompile(`CREATE ROLE ("[^"]*"|[a-z_][a-z0-9_$]*);`)
	fakeDrop   = regexp.MustCompile(`DROP ROLE IF EXISTS ("[^"]*"|[a-z_][a-z0-9_$]*);`)
)

func newFakeDB() *fakeDB {
	return &fakeDB{dbs: map[string]string{"": "ROLES-HERE\n", "possessio": "DEVICES-HERE\n"}}
}

func (f *fakeDB) Dump() ([]Dump, error) {
	var out []Dump
	for n, s := range f.dbs {
		out = append(out, Dump{Name: n, SQL: []byte(s)})
	}
	if len(out) == 1 {
		return out, ErrNoDatabase
	}
	return out, nil
}

func (f *fakeDB) Load(d Dump) (bool, error) {
	f.loads++
	if f.refuse != nil && f.refuse(d, f.loads) {
		return false, errors.New("refused")
	}
	_, had := f.dbs[d.Name]
	if d.Name == "" {
		if f.roles == nil {
			f.roles = map[string]bool{}
		}
		for _, m := range fakeCreate.FindAllSubmatch(d.SQL, -1) {
			f.roles[string(m[1])] = true
		}
		for _, m := range fakeDrop.FindAllSubmatch(d.SQL, -1) {
			delete(f.roles, string(m[1]))
		}
	}
	if d.Name != "" || !(bytes.HasPrefix(d.SQL, []byte("DO $possessio$ BEGIN CREATE ROLE")) || bytes.HasPrefix(d.SQL, []byte("DROP ROLE"))) || bytes.Contains(d.SQL, []byte("PASSWORD")) {
		f.dbs[d.Name] = string(d.SQL)
	}
	return !had, nil
}

func (f *fakeDB) Drop(n string) error {
	if f.noDrop {
		return errors.New("drop refused")
	}
	delete(f.dbs, n)
	return nil
}

// atomicEnv has a copy with two databases, and a server that moved on since.
func atomicEnv(t *testing.T) (*env, *Plan) {
	t.Helper()
	e := withData(t)
	e.o.Dump = func() ([]Dump, error) {
		return []Dump{{SQL: []byte("CREATE ROLE possessio_gate;\nALTER ROLE possessio_gate PASSWORD 'old';\n")},
			{Name: "keycloak", SQL: []byte("USERS-1\n")}, {Name: "possessio", SQL: []byte("DEVICES-1\n")}}, nil
	}
	rec := e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	e.write("data/vault/data/core/_keyring", "ring-2", 0o600)
	e.write("etc/apps.env", "NEW\n", 0o644)
	e.write("etc/secrets/postgres-gate-password", "pw-new", 0o400)
	p, err := NewPlan(rec, b, e.o.Layout, "m1", "0.1.24", false, DataRestore)
	if err != nil {
		t.Fatal(err)
	}
	return e, p
}

func (e *env) untouched(what string) {
	e.t.Helper()
	if e.read("etc/apps.env") != "NEW\n" || e.read("etc/secrets/postgres-gate-password") != "pw-new" || e.read("data/vault/data/core/_keyring") != "ring-2" {
		e.t.Errorf("%s: files changed", what)
	}
	for _, g := range []string{"/etc/.*restore*", "/etc/*/.*restore*", "/data/*.restore*"} {
		if l, _ := filepath.Glob(e.dir + g); len(l) != 0 {
			e.t.Errorf("%s: left behind %v", what, l)
		}
	}
}

// BK-BKP23, ST-1137: whatever step fails, database, accounts and files go
// back to what they were, together.
func TestRestoreUndoesEveryStep(t *testing.T) {
	is := func(name string) func(Dump, int) bool {
		done := false
		return func(d Dump, _ int) bool { hit := d.Name == name && !done; done = done || hit; return hit }
	}
	for _, c := range []struct {
		name   string
		refuse func(Dump, int) bool
		files  bool
	}{
		{"accounts", is(""), false},
		{"first database", is("keycloak"), false},
		{"second database", is("possessio"), false},
		{"passwords", func(d Dump, _ int) bool { return d.Name == "" && bytes.Contains(d.SQL, []byte("'old'")) }, false},
		{"files", nil, true},
	} {
		e, p := atomicEnv(t)
		db := newFakeDB()
		db.refuse = c.refuse
		before := maps.Clone(db.dbs)
		if c.files { // depois do banco, um destino vira pasta: a troca falha no meio
			db.refuse = func(d Dump, _ int) bool {
				if bytes.Contains(d.SQL, []byte("'old'")) {
					if err := errors.Join(os.Remove(e.dir+"/etc/secrets/postgres-gate-password"), os.MkdirAll(e.dir+"/etc/secrets/postgres-gate-password/x", 0o750)); err != nil {
						t.Error(err)
					}
				}
				return false
			}
		}
		_, err := p.Apply(os.Getuid() == 0, db)
		if err == nil || errors.Is(err, ErrHalf) {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.files {
			if err := os.RemoveAll(e.dir + "/etc/secrets/postgres-gate-password"); err != nil {
				t.Fatal(err)
			}
			e.write("etc/secrets/postgres-gate-password", "pw-new", 0o400)
		}
		if !maps.Equal(db.dbs, before) {
			t.Errorf("%s: database %q", c.name, db.dbs)
		}
		if len(db.roles) != 0 { // possessio_gate came only from the copy
			t.Errorf("%s: accounts from the copy left behind: %v", c.name, db.roles)
		}
		e.untouched(c.name)
	}
}

// ST-1137: an undo that fails says so, and the same restore repeated ends whole.
func TestRestoreHalfway(t *testing.T) {
	e, p := atomicEnv(t)
	db := newFakeDB()
	db.noDrop = true
	db.refuse = func(d Dump, _ int) bool { return d.Name == "possessio" }
	if _, err := p.Apply(os.Getuid() == 0, db); !errors.Is(err, ErrHalf) {
		t.Fatalf("%v", err)
	}
	e.untouched("halfway")
	db.refuse = nil
	if _, err := p.Apply(os.Getuid() == 0, db); err != nil {
		t.Fatal(err)
	}
	if db.dbs["keycloak"] != "USERS-1\n" || db.dbs["possessio"] != "DEVICES-1\n" || !strings.Contains(db.dbs[""], "'old'") ||
		e.read("etc/secrets/postgres-gate-password") != "pw-old-SEGREDO" || e.read("data/vault/data/core/_keyring") != "ring-1" {
		t.Fatal("repeating did not restore everything")
	}
}

// BK-BKP23: only the database is gone: it comes back with its passwords, and
// the Vault in use stays.
func TestOnlyDatabaseComesBack(t *testing.T) {
	e := withData(t)
	rec := e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	e.write("data/vault/data/core/_keyring", "ring-2", 0o600)
	e.write("etc/secrets/postgres-gate-password", "pw-new", 0o400)
	p, err := NewPlan(rec, b, e.o.Layout, "m1", "0.1.24", false, DataDatabase)
	if err != nil || p.Data || !p.LoadDB {
		t.Fatalf("%v %+v", err, p)
	}
	db := &fakeDB{dbs: map[string]string{"": "ROLES\n"}}
	if _, err := p.Apply(os.Getuid() == 0, db); err != nil {
		t.Fatal(err)
	}
	if db.dbs["possessio"] != "DEVICES-1\n" || e.read("data/vault/data/core/_keyring") != "ring-2" || e.read("etc/secrets/postgres-gate-password") != "pw-old-SEGREDO" {
		t.Fatal("wrong parts restored")
	}
	for _, m := range []string{"", "m1"} { // máquina sem identidade: fica o que está em uso
		if p, err = NewPlan(rec, b, e.o.Layout, m, "0.1.24", false, DataAuto); err != nil || p.LoadDB || p.Data {
			t.Errorf("machine %q: %v, database %t, Vault %t", m, err, p.LoadDB, p.Data)
		}
	}
}

// A part that cannot be read here is not taken for an empty one.
func TestPlanNeedsTheCurrentState(t *testing.T) {
	e := withData(t)
	rec := e.init()
	b := e.file(e.run(ReasonManual).Made.Name)
	if err := os.RemoveAll(e.dir + "/etc"); err != nil {
		t.Fatal(err)
	}
	e.write("etc", "not a folder", 0o600)
	if _, err := NewPlan(rec, b, e.o.Layout, "m1", "0.1.24", false, DataAuto); err == nil {
		t.Fatal("a folder that could not be read was planned as missing")
	}
}

// BK-BKP01, BK-BKP25: the database counts in the total, and when it does not
// fit the configuration is still copied.
func TestDatabaseTooLargeForTheCopy(t *testing.T) {
	e := withData(t)
	e.init()
	snap := snapshot{data: map[string][]byte{}, total: maxTotal - 4}
	dump := func() ([]Dump, error) {
		return []Dump{{SQL: []byte("R")}, {Name: "possessio", SQL: []byte("12345678")}}, nil
	}
	good := e.o.Dump
	e.o.Dump = dump
	e.with(func(s *Store) {
		st := Status{Parts: s.parts(Status{})}
		if _, err := s.database(&snap, e.now, &st); err == nil || partOf(st, PartDB).Error != "limit" || snap.total != maxTotal-4 {
			t.Fatalf("%v %+v, total %d", err, partOf(st, PartDB), snap.total)
		}
	})
	e.o.Dump = good
	old := maxSealed
	defer func() { maxSealed = old }()
	maxSealed = 64 << 10
	noise := make([]byte, 128<<10)
	var w [4]byte
	for i, x := 0, uint32(1); i < len(noise); i++ { // não comprime
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		binary.BigEndian.PutUint32(w[:], x)
		noise[i] = w[2]
	}
	e.o.Dump = func() ([]Dump, error) { return []Dump{{SQL: []byte("R")}, {Name: "possessio", SQL: noise}}, nil }
	r := e.run(ReasonManual)
	if r.Made == nil || strings.Contains(strings.Join(r.Made.Parts, " "), PartDB) || partOf(r.St, PartDB).Error != "limit" {
		t.Fatalf("%+v %+v", r.Made, partOf(r.St, PartDB))
	}
	e.o.NeedDB = true
	e.with(func(s *Store) {
		if _, err := s.Run(ReasonRestore); err == nil {
			t.Fatal("a copy without the database passed when it was required")
		}
	})
	e.o.NeedDB = false
	e.o.Dump = func() ([]Dump, error) { return []Dump{{SQL: []byte("ROLES")}}, nil }
	if p := partOf(e.run(ReasonManual).St, PartDB); p.Error != "database" {
		t.Fatalf("accounts alone counted as a database: %+v", p)
	}
}

// A person's command waits for the hourly run instead of failing; the timer does not.
func TestOpenWaitsForTheLock(t *testing.T) {
	e := withData(t)
	e.init()
	s, err := Open(e.o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.o); !errors.Is(err, ErrBusy) {
		t.Fatalf("%v", err)
	}
	time.AfterFunc(300*time.Millisecond, func() { _ = s.Close() })
	o := e.o
	o.Wait = 10 * time.Second
	s2, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHasRows(t *testing.T) {
	for sql, want := range map[string]bool{
		"COPY public.d (a) FROM stdin;\n\\.\n":            false,
		"CREATE TABLE d ();\n":                            false,
		"COPY public.d (a) FROM stdin;\nx\n\\.\n":         true,
		"COPY public.d (a, b) FROM stdin;\n\\N\ty\n\\.\n": true,
	} {
		p := &Plan{snap: &snapshot{Manifest: Manifest{Entries: []Entry{{Path: "db/d.sql"}}}, data: map[string][]byte{"db/d.sql": []byte(sql)}}}
		if p.HasRows() != want {
			t.Errorf("%q: %t", sql, !want)
		}
	}
}

// BK-BKP21: a folder of copies made again stays readable by the console's group.
func TestFolderIsMadeForTheConsole(t *testing.T) {
	e := withData(t)
	e.o.Group = os.Getgid()
	if err := os.MkdirAll(e.o.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := chmodIn(e.o.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 {
		e.o.Group = 65532
	}
	e.with(func(*Store) {})
	fi, err := os.Stat(e.o.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, gid := owner(fi); gid != e.o.Group || fi.Mode().Perm() != 0o750 {
		t.Errorf("group %d, mode %v", gid, fi.Mode())
	}
}

// ST-1137: the undo drops only the accounts the copy brought; one that was
// already here stays, with its objects.
func TestUndoKeepsAccountsFromHere(t *testing.T) {
	_, p := atomicEnv(t)
	db := newFakeDB()
	db.dbs[""] = "CREATE ROLE possessio_gate;\nCREATE ROLE \"Velho\";\n"
	db.roles = map[string]bool{"possessio_gate": true, `"Velho"`: true}
	db.refuse = func(d Dump, _ int) bool { return d.Name == "possessio" }
	if _, err := p.Apply(os.Getuid() == 0, db); err == nil || errors.Is(err, ErrHalf) {
		t.Fatalf("%v", err)
	}
	if !db.roles["possessio_gate"] || !db.roles[`"Velho"`] || len(db.roles) != 2 {
		t.Fatalf("accounts: %v", db.roles)
	}
	got := newRoles([]byte("CREATE ROLE a;\nCREATE ROLE \"B c\";\n"), []byte("CREATE ROLE a;\nCREATE ROLE n1;\nCREATE ROLE \"B c\";\nCREATE ROLE \"x\"\"y\";\nCREATE ROLE n1;\n"))
	if strings.Join(got, ",") != `n1,"x""y"` {
		t.Fatalf("new accounts: %q", got)
	}
}

// chmodIn changes the mode through an os.Root of the parent folder.
func chmodIn(dir string, mode os.FileMode) error {
	r, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return r.Chmod(filepath.Base(dir), mode)
}
