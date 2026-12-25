// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Limits of what one copy reads. A configuration folder past them is not a
// configuration folder.
const (
	maxEntries  = 10000
	maxFileSize = 32 << 20
	maxDB       = 256 << 20 // the database dumps, as text
	maxTotal    = 384 << 20 // everything, so that a copy always unpacks
	manifestTar = "manifest.json"
	stableTries = 3
)

// Layout says where each part of the configuration lives on this server. The
// copy names the parts, never the absolute folders.
type Layout struct {
	Config  string // /etc/possessio
	Console string // <data>/console
	Install string // /var/lib/possessio-install
	Vault   string // <data>/vault, the local Vault with the key that unseals it
}

type part struct {
	name string
	dir  string
	skip map[string]bool // paths inside the part that never enter a copy
	data bool            // live data: kept on the same machine unless asked, and restored as a whole
}

// Parts that a copy may leave out, by name.
const (
	PartVault = "vault"
	PartDB    = "db"
)

var dbRe = regexp.MustCompile(`^db/([a-z_][a-z0-9_]{0,62})\.sql$`)

// rolesFile holds the accounts of the database server. The name cannot be a
// database: dbRe has no hyphen.
const rolesFile = "db/roles-all.sql"

func (l Layout) parts() []part {
	return []part{ // db is not a folder: it comes from a dump
		// backup/: the server's half of the keys. relay/gate-jwks.json and seccomp/ come back from the installed release.
		{name: "config", dir: l.Config, skip: map[string]bool{"backup": true, "seccomp": true}},
		// audit/: restoring an older trail over a newer one would erase evidence.
		// sessions.json: who is signed in now is not configuration, and a restore must not sign anyone in.
		{name: "console", dir: l.Console, skip: map[string]bool{"audit": true, "sessions.json": true}},
		{name: "install", dir: l.Install},
		{name: PartVault, dir: l.Vault, data: true},
		{name: PartDB, data: true},
	}
}

func (l Layout) dir(name string) (part, bool) {
	for _, p := range l.parts() {
		if p.name == name {
			return p, true
		}
	}
	return part{}, false
}

// Entry is one file or folder of a copy.
type Entry struct {
	Path   string `json:"path"` // part/relative path
	Dir    bool   `json:"dir,omitempty"`
	Mode   uint32 `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Skip is a file left out, with a fixed reason: link, special, too_large,
// unreadable.
type Skip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Manifest lists what a copy holds; it travels encrypted.
type Manifest struct {
	V       int     `json:"v"`
	Machine string  `json:"machine"` // hash of the machine id: tells "same server" apart from "new server"
	Entries []Entry `json:"entries"`
	Skipped []Skip  `json:"skipped,omitempty"`
}

type snapshot struct {
	Manifest
	data  map[string][]byte
	total int64
}

var errLimit = errors.New("backup: configuration larger than the limit of a copy")

// errNothing means none of the folders is here: a server that lost them all.
var errNothing = errors.New("backup: nothing to copy: no configuration found")

// collect reads every part. A file that changes while it is read is read
// again: a copy never mixes two versions of one file.
func collect(l Layout, machine string, without map[string]bool) (*snapshot, error) {
	s := &snapshot{Manifest: Manifest{V: 1, Machine: machine}, data: map[string][]byte{}}
	for _, p := range l.parts() {
		if p.dir == "" || without[p.name] {
			continue
		}
		root, err := os.OpenRoot(filepath.Clean(p.dir))
		if errors.Is(err, fs.ErrNotExist) {
			continue // a pasta de respostas do assistente só existe em quem usou o assistente
		}
		if err != nil {
			return nil, err
		}
		err = s.walk(root, p, ".")
		_ = root.Close() // só leitura
		if err != nil {
			return nil, err
		}
	}
	if len(s.data) == 0 {
		return nil, errNothing
	}
	return s, nil
}

func (s *snapshot) walk(root *os.Root, p part, dir string) error {
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	ents, err := d.ReadDir(maxEntries + 1)
	_ = d.Close() // só leitura
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		rel := path.Join(dir, e.Name())
		if p.skip[rel] || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		if len(s.Entries)+len(s.Skipped) >= maxEntries {
			return errLimit
		}
		name := p.name + "/" + rel
		fi, err := root.Lstat(rel)
		if errors.Is(err, fs.ErrNotExist) {
			continue // apagado entre a listagem e a leitura
		}
		if err != nil {
			return err
		}
		uid, gid := owner(fi)
		en := Entry{Path: name, Mode: uint32(fi.Mode().Perm()), UID: uid, GID: gid}
		switch {
		case fi.IsDir():
			en.Dir = true
			s.Entries = append(s.Entries, en)
			if err := s.walk(root, p, rel); err != nil {
				return err
			}
		case fi.Mode()&fs.ModeSymlink != 0:
			s.Skipped = append(s.Skipped, Skip{name, "link"})
		case !fi.Mode().IsRegular():
			s.Skipped = append(s.Skipped, Skip{name, "special"})
		case fi.Size() > maxFileSize:
			s.Skipped = append(s.Skipped, Skip{name, "too_large"})
		default:
			b, err := readStable(root, rel)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				s.Skipped = append(s.Skipped, Skip{name, "unreadable"})
				continue
			}
			if s.total += int64(len(b)); s.total > maxTotal {
				return errLimit
			}
			sum := sha256.Sum256(b)
			en.Size, en.SHA256 = int64(len(b)), hex.EncodeToString(sum[:])
			s.Entries = append(s.Entries, en)
			s.data[name] = b
		}
	}
	return nil
}

// add puts something that is not a file of this server, a dump, in the copy.
func (s *snapshot) add(name string, b []byte) {
	sum := sha256.Sum256(b)
	s.Entries = append(s.Entries, Entry{Path: name, Mode: 0o600, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])})
	s.data[name] = b
	s.total += int64(len(b))
}

// drop takes a part out of the copy.
func (s *snapshot) drop(part string) {
	s.Entries = slices.DeleteFunc(s.Entries, func(e Entry) bool {
		if !strings.HasPrefix(e.Path, part+"/") {
			return false
		}
		s.total -= int64(len(s.data[e.Path]))
		delete(s.data, e.Path)
		return true
	})
}

// has names the parts that are really in the copy.
func (s *snapshot) has() []string {
	var out []string
	for _, e := range s.Entries {
		if n, _, _ := strings.Cut(e.Path, "/"); len(out) == 0 || out[len(out)-1] != n {
			out = append(out, n)
		}
	}
	return out
}

func readStable(root *os.Root, rel string) ([]byte, error) {
	for range stableTries {
		// O_NOFOLLOW and O_NONBLOCK: a link or a pipe swapped in after the Lstat is neither followed nor waited for.
		f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		before, err := f.Stat()
		if err == nil && !before.Mode().IsRegular() {
			err = errors.New("not a regular file")
		}
		var b []byte
		if err == nil {
			b, err = io.ReadAll(io.LimitReader(f, maxFileSize+1))
		}
		var after fs.FileInfo
		if err == nil {
			after, err = f.Stat()
		}
		_ = f.Close() // só leitura
		if err != nil {
			return nil, err
		}
		if len(b) <= maxFileSize && int64(len(b)) == after.Size() && after.ModTime().Equal(before.ModTime()) {
			return b, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, errors.New("file keeps changing")
}

// volatile files change by themselves all the time; they enter every copy but
// do not cause one.
var volatile = map[string]bool{
	"console/learn-state.json":       true,
	"console/keys-seen":              true,
	"config/secrets/vault-token":     true,
	"config/relay/gate-jwks.json":    true,
	"config/possessio-waf.json.prev": true,
}

// fingerprint changes when the configuration changes: content, mode, owner,
// a file more or a file less.
func (s *snapshot) fingerprint() string {
	h := sha256.New()
	for _, e := range s.Entries {
		if volatile[e.Path] || strings.HasPrefix(e.Path, "config/providers/") || strings.HasPrefix(e.Path, PartDB+"/") || vaultNoise(e.Path) {
			continue
		}
		sum := e.SHA256
		if e.Path == "console/operators.json" {
			sum = operatorsSum(s.data[e.Path])
		}
		_, _ = fmt.Fprintf(h, "%q %t %o %d %d %s\n", e.Path, e.Dir, e.Mode, e.UID, e.GID, sum)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// vaultNoise: the local Vault rewrites leases, tokens and counters by itself;
// its keys and what is stored in it are under data/logical.
func vaultNoise(p string) bool {
	return strings.HasPrefix(p, PartVault+"/data") && !strings.HasPrefix(p, PartVault+"/data/logical/")
}

// operatorsSum ignores what every sign-in rewrites (time and counter), so a
// sign-in is not a configuration change and a new passkey is.
func operatorsSum(b []byte) string {
	var v any
	if json.Unmarshal(b, &v) == nil {
		stripUse(v)
		if c, err := json.Marshal(v); err == nil {
			b = c
		}
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func stripUse(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			if k == "last_used" || k == "sign_count" {
				delete(x, k)
				continue
			}
			stripUse(c)
		}
	case []any:
		for _, c := range x {
			stripUse(c)
		}
	}
}

func (s *snapshot) pack() ([]byte, error) {
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	mb, err := json.Marshal(s.Manifest)
	if err != nil {
		return nil, err
	}
	put := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := put(manifestTar, mb); err != nil {
		return nil, err
	}
	for _, e := range s.Entries {
		if e.Dir {
			continue
		}
		if err := put(e.Path, s.data[e.Path]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// unpack reads a payload and checks every file against the manifest: names
// inside the known parts only, no repeats, nothing missing or left over.
func unpack(l Layout, payload []byte) (*snapshot, error) {
	gz, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, ErrFormat
	}
	tr := tar.NewReader(io.LimitReader(gz, maxTotal+(64<<20)))
	next := func() (string, []byte, error) {
		h, err := tr.Next()
		if err != nil {
			return "", nil, err
		}
		if h.Typeflag != tar.TypeReg {
			return "", nil, ErrFormat
		}
		limit := int64(maxFileSize)
		if strings.HasPrefix(h.Name, PartDB+"/") {
			limit = maxDB
		}
		b, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil || int64(len(b)) > limit {
			return "", nil, ErrFormat
		}
		return h.Name, b, nil
	}
	name, mb, err := next()
	if err != nil || name != manifestTar {
		return nil, ErrFormat
	}
	s := &snapshot{data: map[string][]byte{}}
	if err := json.Unmarshal(mb, &s.Manifest); err != nil || s.V != 1 || len(s.Entries) > maxEntries {
		return nil, ErrFormat
	}
	want := map[string]Entry{}
	seen := map[string]bool{}
	for _, e := range s.Entries {
		if !validPath(l, e.Path) || seen[e.Path] || e.Mode > 0o777 || e.UID < 0 || e.GID < 0 {
			return nil, fmt.Errorf("%w: entry %q", ErrFormat, e.Path)
		}
		seen[e.Path] = true
		if !e.Dir {
			want[e.Path] = e
		}
	}
	for {
		name, b, err := next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, ErrFormat
		}
		e, ok := want[name]
		sum := sha256.Sum256(b)
		if !ok || hex.EncodeToString(sum[:]) != e.SHA256 {
			return nil, fmt.Errorf("%w: file %q", ErrFormat, name)
		}
		delete(want, name)
		s.data[name] = b
	}
	if len(want) != 0 {
		return nil, fmt.Errorf("%w: %d files missing", ErrFormat, len(want))
	}
	return s, nil
}

func validPath(l Layout, p string) bool {
	name, rel, ok := strings.Cut(p, "/")
	if !ok || rel == "" || rel == "." || path.Clean(rel) != rel || !filepath.IsLocal(rel) || strings.ContainsRune(rel, 0) {
		return false
	}
	pt, ok := l.dir(name)
	if !ok {
		return false
	}
	if name == PartDB {
		return p == rolesFile || dbRe.MatchString(p)
	}
	first, _, _ := strings.Cut(rel, "/")
	return !pt.skip[first]
}
