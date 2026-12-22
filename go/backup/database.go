// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"syscall"
	"time"
)

// Dump is one database as SQL text. Name "" holds the accounts of the
// database server (pg_dumpall --roles-only).
type Dump struct {
	Name string
	SQL  []byte
}

// ErrDumpLimit means a dump does not fit in a copy.
var ErrDumpLimit = errors.New("backup: database larger than the limit of a copy")

// ErrNoDatabase means the server answers and holds no database at all.
var ErrNoDatabase = errors.New("backup: no database found")

// MaxDump is the size a dump may have.
const MaxDump = maxDB

// part1 finds a part in the status; parts created every one of them.
func part1(st *Status, name string) *PartStatus {
	for i := range st.Parts {
		if st.Parts[i].Name == name {
			return &st.Parts[i]
		}
	}
	return &PartStatus{}
}

func (s *Store) parts(prev Status) []PartStatus {
	set := s.o.Settings
	out := []PartStatus{{Name: PartDB, On: set.Database && s.o.Dump != nil}, {Name: PartVault, On: set.Vault},
		{Name: KindAudit, On: set.Audit}, {Name: KindLogs, On: set.Logs}}
	for i := range out {
		out[i].OK = part1(&prev, out[i].Name).OK
	}
	return out
}

// database adds the dumps to the copy and returns their fingerprint, "" when
// there is none. A database that does not answer never stops the
// configuration from being copied: the part says so and the console warns.
func (s *Store) database(snap *snapshot, now time.Time, st *Status) (string, error) {
	p := part1(st, PartDB)
	if !p.On {
		return "", nil
	}
	fail := func(code string, err error) (string, error) {
		p.Error = code
		return "", err
	}
	dumps, err := s.o.Dump()
	if errors.Is(err, ErrDumpLimit) {
		return fail("limit", err)
	}
	if err != nil {
		return fail("database", err)
	}
	if !slices.ContainsFunc(dumps, func(d Dump) bool { return d.Name == "" && len(d.SQL) > 0 }) ||
		!slices.ContainsFunc(dumps, func(d Dump) bool { return d.Name != "" }) {
		return fail("database", ErrNoDatabase) // contas sem banco, ou banco sem contas, não restauram nada
	}
	sort.Slice(dumps, func(i, j int) bool { return dumps[i].Name < dumps[j].Name })
	h := sha256.New()
	var total int
	names := make([]string, 0, len(dumps))
	for _, d := range dumps {
		name := "db/" + d.Name + ".sql"
		if d.Name == "" {
			name = rolesFile
		} else if !dbRe.MatchString(name) {
			return fail("database", fmt.Errorf("backup: database name %q", d.Name))
		}
		if total += len(d.SQL); total > maxDB || snap.total+int64(total) > maxTotal {
			return fail("limit", ErrDumpLimit)
		}
		_, _ = fmt.Fprintf(h, "%q\n", name)
		hashDump(h, d.SQL)
		names = append(names, name)
	}
	for i, d := range dumps { // só depois que todos passaram
		snap.add(names[i], d.SQL)
	}
	p.OK = now
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashDump leaves out the \restrict token, random in every dump.
func hashDump(w io.Writer, sql []byte) {
	for l := range bytes.Lines(sql) {
		if !bytes.HasPrefix(l, []byte(`\restrict `)) && !bytes.HasPrefix(l, []byte(`\unrestrict `)) {
			_, _ = w.Write(l)
		}
	}
}

var createRole = regexp.MustCompile(`(?m)^CREATE ROLE ("(?:[^"]|"")+"|[a-z_][a-z0-9_$]*);[ \t]*$`)

// Database is the live database that a restore writes to.
type Database interface {
	// Dump copies every database and the accounts; ErrNoDatabase with the accounts alone when there is none.
	Dump() ([]Dump, error)
	// Load runs a dump in one transaction, creating the database if it is missing, and says whether it did. It leaves
	// nothing behind when it fails. Name "" runs on the server itself.
	Load(Dump) (created bool, err error)
	Drop(name string) error
}

var (
	// ErrNeedDatabase means the plan loads a database and none was given: the files alone would hold passwords that no
	// account has.
	ErrNeedDatabase = errors.New("backup: this restore needs the database running")
	// ErrHalf means a restore failed and could not be undone: the database and the files may not match.
	ErrHalf = errors.New("backup: the restore stopped halfway and could not be undone")
)

// Databases names the databases that the copy holds.
func (p *Plan) Databases() []string {
	var out []string
	for _, e := range p.snap.Entries {
		if m := dbRe.FindStringSubmatch(e.Path); m != nil {
			out = append(out, m[1])
		}
	}
	slices.Sort(out)
	return out
}

var copyRow = regexp.MustCompile(`(?m)^COPY .* FROM stdin;\n(?:[^\\\n]|\\[^.])|^INSERT INTO `)

// HasRows says whether the databases of the copy hold any row.
func (p *Plan) HasRows() bool {
	return slices.ContainsFunc(p.Databases(), func(n string) bool { return copyRow.Match(p.snap.data["db/"+n+".sql"]) })
}

func roleStatements(sql []byte) (create, all []byte) {
	const wrapped = "DO $$possessio$$ BEGIN CREATE ROLE $1; EXCEPTION WHEN duplicate_object THEN NULL; END $$possessio$$;"
	for _, m := range createRole.FindAll(sql, -1) {
		create = append(append(create, createRole.ReplaceAll(m, []byte(wrapped))...), '\n')
	}
	return create, createRole.ReplaceAll(sql, []byte(wrapped))
}

// newRoles lists, in order, the accounts the copy creates that the server here
// does not have.
func newRoles(here, copied []byte) []string {
	have := map[string]bool{}
	for _, m := range createRole.FindAllSubmatch(here, -1) {
		have[string(m[1])] = true
	}
	var fresh []string
	for _, m := range createRole.FindAllSubmatch(copied, -1) {
		if n := string(m[1]); !have[n] && !slices.Contains(fresh, n) {
			fresh = append(fresh, n)
		}
	}
	return fresh
}

// loadDatabases puts every database of the copy in place. The accounts the
// dumps name are created first, without a password; the passwords change last,
// once every database is in. On failure what was done is undone.
func (p *Plan) loadDatabases(db Database, u *undo) error {
	now, err := db.Dump()
	if err != nil && !errors.Is(err, ErrNoDatabase) {
		return fmt.Errorf("backup: the database here could not be read, nothing was changed: %w", err)
	}
	before := map[string][]byte{}
	for _, d := range now {
		before[d.Name] = d.SQL
	}
	if len(before[""]) == 0 {
		return errors.New("backup: the accounts of the database here could not be read, nothing was changed")
	}
	create, all := roleStatements(p.snap.data[rolesFile])
	// Accounts that only the copy has are dropped on undo: the undo runs last to
	// first, so after the databases that may hold their objects are back.
	if fresh := newRoles(before[""], p.snap.data[rolesFile]); len(fresh) > 0 {
		u.add(func() error {
			var drop []byte
			for _, n := range fresh {
				drop = append(drop, "DROP ROLE IF EXISTS "+n+";\n"...)
			}
			_, err := db.Load(Dump{SQL: drop})
			return err
		})
	}
	if len(create) > 0 {
		if _, err := db.Load(Dump{SQL: create}); err != nil {
			return err
		}
	}
	for _, n := range p.Databases() {
		created, err := db.Load(Dump{Name: n, SQL: p.snap.data["db/"+n+".sql"]})
		if err != nil {
			return err
		}
		old, had := before[n]
		switch {
		case created:
			u.add(func() error { return db.Drop(n) })
		case had:
			u.add(func() error { _, err := db.Load(Dump{Name: n, SQL: old}); return err })
		default:
			u.add(func() error { return fmt.Errorf("no copy of %s", n) })
		}
	}
	if _, err := db.Load(Dump{SQL: all}); err != nil {
		return err
	}
	u.add(func() error { _, back := roleStatements(before[""]); _, err := db.Load(Dump{SQL: back}); return err })
	return nil
}

// undo holds what takes a restore back, run from the last to the first.
type undo []func() error

func (u *undo) add(f func() error) { *u = append(*u, f) }

// fail undoes everything and returns why the restore stopped.
func (u *undo) fail(cause error) error {
	for _, f := range slices.Backward(*u) {
		if err := f(); err != nil {
			cause = errors.Join(ErrHalf, cause, err)
		}
	}
	*u = nil
	return cause
}

// reserve is what a copy must leave free: the database shares this disk, and
// a backup that fills it takes the protection down.
const reserve = 512 << 20

var errDisk = errors.New("backup: not enough free space on the disk")

func (s *Store) room(dir string, n int) error {
	free := s.o.Free
	if free == nil {
		free = diskFree
	}
	f, err := free(dir)
	if err != nil {
		return err
	}
	if n < 0 || f < reserve || f-reserve < uint64(n) {
		return errDisk
	}
	return nil
}

// RoomToLoad says whether the disk takes the databases of a plan: the tables,
// the indexes and the log of one transaction, on top of what is there.
func (s *Store) RoomToLoad(p *Plan) error {
	n := 0
	for _, d := range p.Databases() {
		n += len(p.snap.data["db/"+d+".sql"])
	}
	return s.room(s.o.Dir, 3*n)
}

func diskFree(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	size := int64(st.Bsize) // o tipo do campo muda por sistema
	if size <= 0 {
		return 0, errDisk
	}
	return st.Bavail * uint64(size), nil
}
