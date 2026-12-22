// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// What a restore does with a file.
const (
	ActCreate = "create"
	ActChange = "change"
	ActSame   = "same"
	ActKeep   = "keep"   // in the copy, but this server's own file stays
	ActExtra  = "extra"  // on this server, not in the copy: stays
	ActRemove = "remove" // on this server, not in the copy, inside a part restored as a whole: goes
	ActLoad   = "load"   // a database: loaded, not written as a file
)

// Action is one line of a restore plan.
type Action struct {
	Path string `json:"path"`
	Do   string `json:"do"`
	Why  string `json:"why,omitempty"` // for keep: this_server, database, vault, live_data
}

// Plan is what a restore would do, before anything is written.
type Plan struct {
	Header      Header   `json:"header"`
	SameMachine bool     `json:"same_machine"`
	Data        bool     `json:"data"`    // the local Vault goes back too
	LoadDB      bool     `json:"load_db"` // the database goes back too
	Actions     []Action `json:"actions"`
	snap        *snapshot
	layout      Layout
}

// Data says what a restore does with live data (the database and the local
// Vault). Putting an old database back undoes enrolments and, worse,
// revocations made since; losing the server is the case that needs it.
type Data int

// DataAuto keeps the data on the machine that made the copy and restores it
// on another one. A machine that cannot be told apart counts as the same.
const (
	DataAuto Data = iota
	DataKeep
	DataRestore
	DataDatabase // the database here is gone: it comes back, the Vault in use stays
)

// ErrVersion means the copy is of another version of the suite.
var ErrVersion = errors.New("backup: the copy is of another version of the suite")

// bound says why a file that already exists here is not replaced: it opens
// something the copy does not carry, or it describes this very machine.
func bound(p string, sameMachine, data bool) string {
	switch {
	case p == "config/host.env" && !sameMachine:
		return "this_server" // LSM, runtime e base protegida desta máquina
	case !data && strings.HasPrefix(p, "config/secrets/postgres-") && strings.HasSuffix(p, "-password"):
		return "database" // a senha com que o banco daqui foi criado
	case p == "config/secrets/vault-token", p == "config/relay/gate-jwks.json":
		return "vault" // da chave de asserção em uso aqui
	}
	return ""
}

// NewPlan verifies and opens a copy and compares it with this server.
func NewPlan(r *Recovery, b []byte, l Layout, machine, version string, otherVersion bool, data Data) (*Plan, error) {
	h, payload, err := open(r, b)
	if err != nil {
		return nil, err
	}
	if h.Kind != "" {
		return nil, ErrSegment
	}
	if h.Version != version && !otherVersion {
		return nil, fmt.Errorf("%w: copy %q, installed %q", ErrVersion, h.Version, version)
	}
	s, err := unpack(l, payload)
	if err != nil {
		return nil, err
	}
	p := &Plan{Header: h, SameMachine: machine != "" && s.Machine == machine, snap: s, layout: l}
	p.Data = data == DataRestore || data == DataAuto && machine != "" && s.Machine != "" && s.Machine != machine
	in, whole := map[string]bool{}, map[string]bool{}
	hasDB := false
	for _, e := range s.Entries {
		n, _, _ := strings.Cut(e.Path, "/")
		whole[n] = true
		hasDB = hasDB || dbRe.MatchString(e.Path)
	}
	p.LoadDB = hasDB && len(s.data[rolesFile]) > 0 && (p.Data || data == DataDatabase)
	for _, e := range s.Entries {
		in[e.Path] = true
		pt, rel := p.at(e.Path)
		if pt.name == PartDB {
			a := Action{Path: e.Path, Do: ActLoad}
			if !p.LoadDB {
				a.Do, a.Why = ActKeep, "live_data"
			}
			p.Actions = append(p.Actions, a)
			continue
		}
		if pt.data && !p.Data && exists(pt.dir) {
			p.Actions = append(p.Actions, Action{Path: e.Path, Do: ActKeep, Why: "live_data"})
			continue
		}
		have, same, err := current(pt.dir, rel, e)
		if err != nil {
			return nil, err
		}
		why := bound(e.Path, p.SameMachine, p.LoadDB)
		switch {
		case !have:
			p.Actions = append(p.Actions, Action{Path: e.Path, Do: ActCreate})
		case same:
			p.Actions = append(p.Actions, Action{Path: e.Path, Do: ActSame})
		case why != "":
			p.Actions = append(p.Actions, Action{Path: e.Path, Do: ActKeep, Why: why})
		default:
			p.Actions = append(p.Actions, Action{Path: e.Path, Do: ActChange})
		}
	}
	now, err := collect(l, machine, nil)
	if err != nil && !errors.Is(err, errNothing) {
		return nil, fmt.Errorf("backup: what is here now could not be read: %w", err)
	}
	if err == nil {
		for _, e := range now.Entries {
			if in[e.Path] || e.Dir {
				continue
			}
			a := Action{Path: e.Path, Do: ActExtra}
			// Files of two Vaults in one folder do not open: the part goes back as a whole.
			if pt, _ := p.at(e.Path); pt.data && p.Data && whole[pt.name] {
				a.Do = ActRemove
			}
			p.Actions = append(p.Actions, a)
		}
	}
	sort.SliceStable(p.Actions, func(i, j int) bool { return p.Actions[i].Path < p.Actions[j].Path })
	return p, nil
}

func exists(dir string) bool {
	ents, err := os.ReadDir(filepath.Clean(dir))
	return err == nil && len(ents) > 0
}

func (p *Plan) at(name string) (part, string) {
	part, rel, _ := strings.Cut(name, "/")
	pt, _ := p.layout.dir(part) // unpack já recusou parte desconhecida
	return pt, rel
}

// current says whether the entry exists here and whether it is identical.
func current(dir, rel string, e Entry) (have, same bool, err error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer func() { _ = root.Close() }() // só leitura
	fi, err := root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if fi.IsDir() != e.Dir || !e.Dir && !fi.Mode().IsRegular() {
		return true, false, fmt.Errorf("backup: %s here is not the same kind of file as in the copy", e.Path)
	}
	uid, gid := owner(fi)
	same = uint32(fi.Mode().Perm()) == e.Mode && uid == e.UID && gid == e.GID
	if e.Dir || !same {
		return true, same, nil
	}
	b, err := root.ReadFile(rel)
	if err != nil {
		return true, false, err
	}
	sum := sha256.Sum256(b)
	return true, hex.EncodeToString(sum[:]) == e.SHA256, nil
}

// swapped says whether a part goes back as a whole folder: files of two
// Vaults in one folder do not open.
func (p *Plan) swapped(pt part) bool {
	return pt.data && pt.name != PartDB && (p.Data || !exists(pt.dir))
}

// Apply writes the plan. Everything is first written next to its place, so a
// full disk or a lost permission changes nothing; then the databases go in,
// and the files take their places last. Whatever fails, what was done is
// undone; ErrHalf says that not even that worked. db may be nil when the plan
// loads no database. chown false is for tests without root.
func (p *Plan) Apply(chown bool, db Database) (int, error) {
	if p.LoadDB && db == nil {
		return 0, ErrNeedDatabase
	}
	w := &writer{p: p, chown: chown, roots: map[string]*os.Root{}}
	defer w.close()
	if err := w.stage(); err != nil {
		return 0, err
	}
	var u undo
	var err error
	if p.LoadDB {
		err = p.loadDatabases(db, &u)
	}
	if err == nil {
		err = w.place(&u)
	}
	if err != nil {
		err = u.fail(err)
		w.keep = errors.Is(err, ErrHalf)
		return 0, err
	}
	return len(w.files) + w.whole, nil
}

type staged struct {
	root          *os.Root
	tmp, old, dst string
}

type writer struct {
	p     *Plan
	chown bool
	roots map[string]*os.Root
	files []staged
	dirs  []string // parts that go back as a whole folder
	whole int      // files in them
	keep  bool     // not undone: what was here before stays next to its place
}

const (
	stageDir = ".restore"     // the whole part, next to its place
	oldDir   = ".restore.old" // the one it replaces, until the restore ends
)

func (w *writer) close() {
	for _, f := range w.files {
		_ = f.root.Remove(f.tmp) // os já renomeados não existem mais
		if !w.keep {
			_ = f.root.Remove(f.old)
		}
	}
	for _, d := range w.dirs {
		_ = os.RemoveAll(d + stageDir)
		if exists(d) && !w.keep {
			_ = os.RemoveAll(d + oldDir)
		}
	}
	for _, r := range w.roots {
		_ = r.Close() // cada arquivo já foi sincronizado
	}
}

func (w *writer) own(root *os.Root, name string, uid, gid int) error {
	if !w.chown {
		return nil
	}
	return root.Lchown(name, uid, gid)
}

// open gives the folder where a part is written: its own, or a new one next
// to it when it goes back as a whole.
func (w *writer) open(pt part) (*os.Root, error) {
	if r := w.roots[pt.name]; r != nil {
		return r, nil
	}
	dir := pt.dir
	if w.p.swapped(pt) {
		if _, err := os.Lstat(dir + oldDir); err == nil && !exists(dir) {
			return nil, fmt.Errorf("backup: %s%s is left from an interrupted restore: put it back or remove it first", dir, oldDir)
		}
		if exists(dir) {
			if err := os.RemoveAll(dir + oldDir); err != nil {
				return nil, err
			}
		}
		dir += stageDir
		if err := os.RemoveAll(dir); err != nil { // sobra de uma restauração interrompida
			return nil, err
		}
		w.dirs = append(w.dirs, pt.dir)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil { // só quando a pasta falta; as de dentro levam o modo da cópia
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	w.roots[pt.name] = r
	if dir == pt.dir {
		return r, nil
	}
	if fi, err := os.Lstat(pt.dir); err == nil {
		uid, gid := owner(fi)
		if err := w.own(r, ".", uid, gid); err != nil {
			return nil, err
		}
		return r, r.Chmod(".", fi.Mode().Perm())
	}
	return r, r.Chmod(".", 0o700)
}

func (w *writer) stage() error {
	do := map[string]string{}
	for _, a := range w.p.Actions {
		do[a.Path] = a.Do
	}
	for _, e := range w.p.snap.Entries {
		pt, rel := w.p.at(e.Path)
		whole := w.p.swapped(pt)
		if a := do[e.Path]; !whole && a != ActCreate && a != ActChange {
			continue
		}
		root, err := w.open(pt)
		if err != nil {
			return err
		}
		mode := fs.FileMode(e.Mode)
		if e.Dir { // a pasta vem antes do que está dentro dela no manifesto
			if err := root.Mkdir(rel, mode); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			if err := w.own(root, rel, e.UID, e.GID); err != nil {
				return err
			}
			if err := root.Chmod(rel, mode); err != nil {
				return err
			}
			continue
		}
		name := rel
		if !whole {
			side := path.Join(path.Dir(rel), "."+path.Base(rel))
			f := staged{root: root, tmp: side + ".restore.tmp", old: side + ".restore-old.tmp", dst: rel}
			_, _ = root.Remove(f.tmp), root.Remove(f.old) // sobras de uma restauração interrompida
			name, w.files = f.tmp, append(w.files, f)
		} else {
			w.whole++
		}
		// 0600 até o dono certo: um segredo nunca fica legível por outro usuário no caminho.
		if err := writeAtomic(root, name, w.p.snap.data[e.Path], 0o600); err != nil {
			return err
		}
		if err := w.own(root, name, e.UID, e.GID); err != nil {
			return err
		}
		if err := root.Chmod(name, mode); err != nil {
			return err
		}
	}
	return nil
}

// place puts what was staged where it belongs.
func (w *writer) place(u *undo) error {
	for _, d := range w.dirs {
		switch err := os.Rename(d, d+oldDir); {
		case err == nil:
			u.add(func() error { return os.Rename(d+oldDir, d) })
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
		if err := os.Rename(d+stageDir, d); err != nil {
			return err
		}
		u.add(func() error { return os.Rename(d, d+stageDir) })
	}
	for i, f := range w.files {
		err := f.root.Link(f.dst, f.old)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		had := err == nil
		if err := f.root.Rename(f.tmp, f.dst); err != nil {
			return fmt.Errorf("backup: stopped after %d of %d files: %w", i, len(w.files), err)
		}
		if had {
			u.add(func() error { return f.root.Rename(f.old, f.dst) })
		} else {
			u.add(func() error { return f.root.Remove(f.dst) })
		}
	}
	return nil
}
