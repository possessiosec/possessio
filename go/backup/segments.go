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
	"sort"
	"strconv"
	"syscall"
	"time"
)

// The audit trail and the logs only grow, so they are not copied whole: each
// run stores what was added since the last one, in a segment encrypted and
// signed like a full copy.
const (
	KindAudit = "audit"
	KindLogs  = "logs"

	segStateFile = ".segments.json"
	segPiece     = 32 << 20 // of one file in a segment
	segTotal     = 64 << 20 // of a segment, before compression
	segPerRun    = 64       // a first run over old logs goes on in the next hour
	segPrune     = 48       // per run: a clock far ahead cannot empty the folder at once
	segTail      = 4 << 10  // compared to know that a file is still the same one
)

// ErrSegment means the file is a piece of the trail or of the logs, not a
// copy that a restore understands.
var ErrSegment = errors.New("backup: this file holds a piece of the audit trail or of the logs: use the logs command")

// Trail is a folder whose files go in segments.
type Trail struct {
	Kind  string   // KindAudit or KindLogs
	Name  string   // what the folder is called in the segments
	Dir   string   //
	Files []string // names or patterns; empty = every regular file
}

// Piece is a stretch of one file.
type Piece struct {
	Path   string `json:"path"` // trail name/file
	Gen    int64  `json:"gen"`  // when this file was first seen from its start: a rotated file starts another
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type segManifest struct {
	V      int     `json:"v"`
	Kind   string  `json:"kind"`
	Pieces []Piece `json:"pieces"`
}

type segFile struct {
	Gen    int64  `json:"gen"`
	Offset int64  `json:"offset"`
	Tail   string `json:"tail"` // hash of the bytes right before the offset
}

type segState struct {
	V     int                `json:"v"`
	Files map[string]segFile `json:"files"` // kind:trail/file
}

var segRe = regexp.MustCompile(`^possessio-(audit|logs)-([0-9]{8}T[0-9]{6}Z)\.pbk$`)

func segName(kind string, t time.Time) string {
	return "possessio-" + kind + "-" + t.UTC().Format(stamp) + ".pbk"
}

type segRef struct {
	name string
	at   time.Time
	size int64
}

// segList lists the segments of a kind, oldest first.
func segList(root *os.Root, kind string) ([]segRef, error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }() // só leitura
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []segRef
	for _, e := range ents {
		m := segRe.FindStringSubmatch(e.Name())
		if m == nil || m[1] != kind || !e.Type().IsRegular() {
			continue
		}
		at, terr := time.Parse(stamp, m[2])
		fi, err := e.Info()
		if terr != nil || err != nil {
			continue
		}
		out = append(out, segRef{e.Name(), at, fi.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

// segments copies what the trail and the logs gained. Each kind fails by
// itself, in its part of the status.
func (s *Store) segments(now time.Time, st *Status) {
	state := s.segState()
	for _, kind := range []string{KindAudit, KindLogs} {
		p := part1(st, kind)
		if p.On {
			if code := s.segRun(kind, now, state); code != "" {
				p.Error = code
			} else {
				p.OK = now
			}
		}
	}
	if s.o.SettingsErr == nil {
		if err := s.pruneSegments(s.root, now); err != nil {
			part1(st, KindLogs).Error = "write"
		}
	}
	for _, kind := range []string{KindAudit, KindLogs} {
		p := part1(st, kind)
		l, err := segList(s.root, kind)
		if err != nil {
			p.Error = "read"
			continue
		}
		p.Count = len(l)
		for _, r := range l {
			p.Bytes += r.size
		}
		if len(l) > 0 {
			p.Oldest = l[0].at
		}
	}
}

func (s *Store) segState() *segState {
	st := &segState{}
	b, err := s.root.ReadFile(segStateFile)
	if err != nil || json.Unmarshal(b, st) != nil || st.V != 1 || st.Files == nil {
		// Without a state everything is copied again under another generation: repeated, never lost.
		return &segState{V: 1, Files: map[string]segFile{}}
	}
	return st
}

func (s *Store) segRun(kind string, now time.Time, state *segState) string {
	k, err := LoadKeys(s.o.KeyDir)
	if err != nil {
		return "keys"
	}
	for range segPerRun {
		next, man, data, more, err := s.gather(kind, now, state)
		if err != nil {
			return "read"
		}
		if len(man.Pieces) == 0 {
			return ""
		}
		payload, err := packSegment(man, data)
		if err != nil {
			return "read"
		}
		b, err := seal(k, Header{Created: now.Truncate(time.Second), Version: s.o.Version, Reason: ReasonChange, Kind: kind, Files: len(man.Pieces)}, payload)
		if err != nil {
			return "limit"
		}
		if s.room(s.o.Dir, len(b)) != nil {
			return "disk"
		}
		name := segName(kind, now)
		for at := now; ; {
			if _, err := s.root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
				break
			}
			at = at.Add(time.Second)
			name = segName(kind, at)
		}
		if writeAtomic(s.root, name, b, 0o600) != nil {
			return "write"
		}
		state.Files = next
		sb, err := json.Marshal(state)
		if err != nil || writeAtomic(s.root, segStateFile, sb, 0o600) != nil {
			return "write"
		}
		if !more {
			return ""
		}
	}
	return ""
}

// gather reads what is new, up to the size of one segment, and returns the
// state that is true once the segment is stored.
func (s *Store) gather(kind string, now time.Time, state *segState) (next map[string]segFile, man segManifest, data [][]byte, more bool, err error) {
	next = map[string]segFile{}
	for k, v := range state.Files {
		next[k] = v
	}
	man = segManifest{V: 1, Kind: kind}
	var total int64
	for _, tr := range s.o.Trails {
		if tr.Kind != kind {
			continue
		}
		root, err := os.OpenRoot(filepath.Clean(tr.Dir))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, man, nil, false, err
		}
		names, err := trailFiles(root, tr.Files)
		for _, n := range names {
			if err != nil || total >= segTotal {
				break
			}
			var ps []Piece
			var ds [][]byte
			var part bool
			key := kind + ":" + tr.Name + "/" + n
			var f segFile
			f, ps, ds, part, err = readNew(root, n, next[key], now.Unix())
			if errors.Is(err, fs.ErrNotExist) {
				err = nil
				continue
			}
			for i := range ps {
				ps[i].Path = tr.Name + "/" + n
				total += ps[i].Size
			}
			more = more || part
			next[key] = f
			man.Pieces, data = append(man.Pieces, ps...), append(data, ds...)
		}
		_ = root.Close() // só leitura
		if err != nil {
			return nil, man, nil, false, err
		}
	}
	return next, man, data, more || total >= segTotal, nil
}

func trailFiles(root *os.Root, want []string) ([]string, error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }() // só leitura
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		ok := len(want) == 0
		for _, w := range want {
			m, _ := path.Match(w, e.Name())
			ok = ok || m
		}
		if ok && e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

func tail(f io.ReaderAt, off int64) (string, error) {
	n := min(off, segTail)
	b := make([]byte, n)
	if _, err := f.ReadAt(b, off-n); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func openPlain(root *os.Root, name string) (*os.File, int64, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errors.New("backup: not a regular file")
	}
	if err != nil {
		_ = f.Close() // só leitura
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

func same(f io.ReaderAt, size int64, was segFile) bool {
	if size < was.Offset {
		return false
	}
	t, err := tail(f, was.Offset)
	return err == nil && t == was.Tail
}

// readNew reads a file from where the last run stopped. A file that shrank
// or was replaced was rotated: the rest of the old one is taken from name.1,
// and the new one starts another generation.
func readNew(root *os.Root, name string, was segFile, gen int64) (segFile, []Piece, [][]byte, bool, error) {
	f, size, err := openPlain(root, name)
	if err != nil {
		return was, nil, nil, false, err
	}
	defer func() { _ = f.Close() }() // só leitura
	var ps []Piece
	var ds [][]byte
	take := func(r io.ReaderAt, size int64, g segFile) (segFile, bool, error) {
		n := min(size-g.Offset, segPiece)
		if n <= 0 {
			return g, false, nil
		}
		b := make([]byte, n)
		if _, err := r.ReadAt(b, g.Offset); err != nil {
			return g, false, err
		}
		sum := sha256.Sum256(b)
		ps, ds = append(ps, Piece{Gen: g.Gen, Offset: g.Offset, Size: n, SHA256: hex.EncodeToString(sum[:])}), append(ds, b)
		g.Offset += n
		g.Tail, err = tail(r, g.Offset)
		return g, g.Offset < size, err
	}
	if was.Gen != 0 && !same(f, size, was) {
		if old, osize, err := openPlain(root, name+".1"); err == nil {
			var left bool
			if same(old, osize, was) {
				was, left, err = take(old, osize, was)
			}
			_ = old.Close() // só leitura
			if left && err == nil {
				return was, ps, ds, true, nil // o resto do arquivo girado vai no próximo pedaço
			}
		}
		if gen <= was.Gen {
			gen = was.Gen + 1
		}
		was = segFile{}
	}
	if was.Gen == 0 {
		if size == 0 {
			return segFile{}, ps, ds, false, nil
		}
		was = segFile{Gen: gen}
	}
	was, left, err := take(f, size, was)
	return was, ps, ds, left, err
}

func packSegment(man segManifest, data [][]byte) ([]byte, error) {
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	mb, err := json.Marshal(man)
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
	for i, b := range data {
		if err := put(strconv.Itoa(i), b); err != nil {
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

var trailPath = regexp.MustCompile(`^[a-z][a-z-]{0,30}/[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)

func unpackSegment(payload []byte, kind string) (segManifest, [][]byte, error) {
	var man segManifest
	gz, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return man, nil, ErrFormat
	}
	const limit = segTotal + 2*segPiece + 16<<20
	tr := tar.NewReader(io.LimitReader(gz, limit))
	next := func() ([]byte, error) {
		h, err := tr.Next()
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg || h.Size > segPiece {
			return nil, ErrFormat
		}
		return io.ReadAll(tr)
	}
	mb, err := next()
	if err != nil || json.Unmarshal(mb, &man) != nil || man.V != 1 || man.Kind != kind || len(man.Pieces) > maxEntries {
		return man, nil, ErrFormat
	}
	data := make([][]byte, 0, len(man.Pieces))
	for _, p := range man.Pieces {
		b, err := next()
		sum := sha256.Sum256(b)
		if err != nil || !trailPath.MatchString(p.Path) || p.Gen <= 0 || p.Offset < 0 || int64(len(b)) != p.Size || hex.EncodeToString(sum[:]) != p.SHA256 {
			return man, nil, fmt.Errorf("%w: piece of %q", ErrFormat, p.Path)
		}
		data = append(data, b)
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		return man, nil, ErrFormat
	}
	return man, data, nil
}

// pruneSegments drops segments past their days and the oldest logs past
// their space. The trail is never dropped for space.
func (s *Store) pruneSegments(root *os.Root, now time.Time) error {
	left := segPrune
	for _, k := range []struct {
		kind string
		days int
		max  int64
	}{{KindAudit, s.o.Settings.AuditDays, -1}, {KindLogs, s.o.Settings.LogsDays, int64(s.o.Settings.LogsMaxMB) << 20}} {
		l, err := segList(root, k.kind)
		if err != nil {
			return err
		}
		var total int64
		for _, r := range l {
			total += r.size
		}
		for i, r := range l {
			old := now.Sub(r.at) > time.Duration(k.days)*24*time.Hour
			big := k.max >= 0 && total > k.max
			if !old && !big || left == 0 || i == len(l)-1 { // o mais novo sempre fica
				break
			}
			if err := root.Remove(r.name); err != nil {
				return err
			}
			total -= r.size
			left--
		}
	}
	return nil
}

func (s *Store) mirrorSegments(dst *os.Root) string {
	for _, kind := range []string{KindAudit, KindLogs} {
		l, err := segList(s.root, kind)
		if err != nil {
			return "write"
		}
		for _, r := range l {
			if fi, err := dst.Stat(r.name); err == nil && fi.Size() == r.size {
				continue
			}
			b, err := s.root.ReadFile(r.name)
			if err != nil {
				return "write"
			}
			if s.room(s.o.Settings.CopyDir, len(b)) != nil {
				return "disk"
			}
			if writeAtomic(dst, r.name, b, 0o600) != nil {
				return "write"
			}
		}
	}
	return ""
}

// Extracted is what Extract found.
type Extracted struct {
	Segments int
	Files    []string
	OtherKey int      // segments that another recovery key opens
	Refused  []string // altered or made by somebody else
	Gaps     []string // files with a stretch missing: a segment was lost or refused
}

// Extract joins the segments of a kind found in from into files under out,
// which must not exist. The live trail is never written over.
func Extract(r *Recovery, from, kind, out string) (Extracted, error) {
	var x Extracted
	if kind != KindAudit && kind != KindLogs {
		return x, errors.New("backup: kind must be audit or logs")
	}
	src, err := os.OpenRoot(filepath.Clean(from))
	if err != nil {
		return x, err
	}
	defer func() { _ = src.Close() }() // só leitura
	l, err := segList(src, kind)
	if err != nil {
		return x, err
	}
	if len(l) == 0 {
		return x, fmt.Errorf("backup: no %s segment in %s", kind, from)
	}
	if err := os.Mkdir(filepath.Clean(out), 0o700); err != nil {
		return x, err
	}
	dst, err := os.OpenRoot(filepath.Clean(out))
	if err != nil {
		return x, err
	}
	defer func() { _ = dst.Close() }() // cada arquivo é fechado com o erro conferido
	size := map[string]int64{}
	gap := map[string]bool{}
	for _, ref := range l {
		if ref.size > MaxFile {
			x.Refused = append(x.Refused, ref.name)
			continue
		}
		b, err := src.ReadFile(ref.name)
		if err != nil {
			return x, err
		}
		h, payload, err := open(r, b)
		if errors.Is(err, ErrWrongKey) {
			x.OtherKey++
			continue
		}
		var man segManifest
		var data [][]byte
		if err == nil && h.Kind == kind {
			man, data, err = unpackSegment(payload, kind)
		} else if err == nil {
			err = ErrFormat
		}
		if err != nil {
			x.Refused = append(x.Refused, ref.name)
			continue
		}
		x.Segments++
		for i, p := range man.Pieces {
			name := p.Path + "." + time.Unix(p.Gen, 0).UTC().Format(stamp)
			have, seen := size[name]
			if !seen {
				x.Files = append(x.Files, name)
			}
			d := data[i]
			switch {
			case p.Offset > have:
				if !gap[name] {
					gap[name] = true
					x.Gaps = append(x.Gaps, name)
				}
			case p.Offset+p.Size <= have:
				continue // repetido: a execução caiu depois de gravar o pedaço
			default:
				d = d[have-p.Offset:]
			}
			if err := appendTo(dst, name, d); err != nil {
				return x, err
			}
			size[name] = p.Offset + p.Size
		}
	}
	sort.Strings(x.Files)
	return x, nil
}

func appendTo(root *os.Root, name string, b []byte) error {
	if err := root.Mkdir(path.Dir(name), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
