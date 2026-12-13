// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package fim scans a directory tree read-only and summarizes it with a
// Merkle root (BK-N40..N43).
package fim

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"possessio/sensor/internal/budget"
)

// Entry types.
const (
	TypeFile    = "file"
	TypeDir     = "dir"
	TypeSymlink = "symlink"
	TypeOther   = "other"
)

// Reasons a file was not hashed.
const (
	SkippedTooLarge   = "too_large"
	SkippedUnreadable = "unreadable"
)

// DefaultMaxFileSize is 64 MiB (BK-N41).
const DefaultMaxFileSize = 64 << 20

// Entry is one path of a scan. MTime is informational: it is not part of the
// Merkle leaf and does not produce a diff, because content is what matters.
type Entry struct {
	Path    string `json:"path"`
	Type    string `json:"type"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	MTime   int64  `json:"mtime"`
	SHA256  string `json:"sha256,omitempty"`
	Target  string `json:"target,omitempty"`
	Skipped string `json:"skipped,omitempty"`
}

// Result of a scan.
type Result struct {
	Entries    []Entry `json:"entries"`
	Root       string  `json:"root"`
	Unreadable int     `json:"unreadable"`
	TooLarge   int     `json:"too_large"`
}

// Options of a scan.
type Options struct {
	MaxFileSize int64           // 0 means DefaultMaxFileSize
	Limiter     *budget.Limiter // nil means unlimited
}

// openFile is replaced in tests.
var openFile = func(p string) (io.ReadCloser, error) { return openReadOnly(p) }

// Scan walks root without following symbolic links. Only an error on the root
// itself stops it; every other failure is recorded in the entry (BK-N23).
func Scan(root string, opt Options) (Result, error) {
	if _, err := os.Lstat(root); err != nil {
		return Result{}, err
	}
	max := opt.MaxFileSize
	if max <= 0 {
		max = DefaultMaxFileSize
	}
	var res Result
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		e := Entry{Path: filepath.ToSlash(rel), UID: -1, GID: -1}
		if walkErr != nil {
			e.Type = TypeDir
			e.Skipped = SkippedUnreadable
			res.Unreadable++
			res.Entries = append(res.Entries, e)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			e.Type = TypeOther
			e.Skipped = SkippedUnreadable
			res.Unreadable++
			res.Entries = append(res.Entries, e)
			return nil
		}
		e.Mode = uint32(info.Mode().Perm())
		e.MTime = info.ModTime().Unix()
		e.UID, e.GID = owner(info)
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			e.Type = TypeSymlink
			if t, err := os.Readlink(p); err == nil {
				e.Target = t
			}
		case info.IsDir():
			e.Type = TypeDir
		case info.Mode().IsRegular():
			e.Type = TypeFile
			e.Size = info.Size()
			if e.Size > max {
				e.Skipped = SkippedTooLarge
				res.TooLarge++
			} else if sum, err := hashFile(p, opt.Limiter); err != nil {
				e.Skipped = SkippedUnreadable
				res.Unreadable++
			} else {
				e.SHA256 = sum
			}
		default:
			e.Type = TypeOther
		}
		res.Entries = append(res.Entries, e)
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	sort.Slice(res.Entries, func(i, j int) bool { return res.Entries[i].Path < res.Entries[j].Path })
	leaves := make([][]byte, len(res.Entries))
	for i := range res.Entries {
		leaves[i] = res.Entries[i].leaf()
	}
	res.Root = MerkleRoot(leaves)
	return res, nil
}

func hashFile(p string, l *budget.Limiter) (string, error) {
	f, err := openFile(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // só leitura
	h := sha256.New()
	var r io.Reader = f
	if l != nil {
		r = l.Reader(f)
	}
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// leaf is the canonical encoding of the fields that define integrity.
func (e Entry) leaf() []byte {
	size := ""
	if e.Type == TypeFile {
		size = strconv.FormatInt(e.Size, 10)
	}
	f := []string{e.Path, e.Type, strconv.FormatUint(uint64(e.Mode), 8), strconv.Itoa(e.UID), strconv.Itoa(e.GID), size, e.SHA256, e.Target, e.Skipped}
	return []byte(strings.Join(f, "\x00"))
}

// MerkleRoot hashes leaves as in RFC 6962: 0x00 prefix for leaves, 0x01 for
// nodes, split at the largest power of two below n.
func MerkleRoot(leaves [][]byte) string {
	if len(leaves) == 0 {
		s := sha256.Sum256(nil)
		return hex.EncodeToString(s[:])
	}
	r := mth(leaves)
	return hex.EncodeToString(r[:])
}

func mth(l [][]byte) [32]byte {
	if len(l) == 1 {
		return sha256.Sum256(append([]byte{0}, l[0]...))
	}
	k := 1
	for k*2 < len(l) {
		k *= 2
	}
	a, b := mth(l[:k]), mth(l[k:])
	buf := make([]byte, 0, 65)
	buf = append(buf, 1)
	buf = append(buf, a[:]...)
	buf = append(buf, b[:]...)
	return sha256.Sum256(buf)
}

// Change kinds (BK-N43).
const (
	Added    = "added"
	Removed  = "removed"
	Modified = "modified"
	Metadata = "metadata"
)

// Change of one path between two scans.
type Change struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

// Diff reports what changed from old to cur, sorted by path.
func Diff(old, cur Result) []Change {
	o := map[string]Entry{}
	for _, e := range old.Entries {
		o[e.Path] = e
	}
	var out []Change
	seen := map[string]bool{}
	for _, n := range cur.Entries {
		seen[n.Path] = true
		p, ok := o[n.Path]
		switch {
		case !ok:
			out = append(out, Change{n.Path, Added})
		case p.Type != n.Type || p.Mode != n.Mode || p.UID != n.UID || p.GID != n.GID || p.Target != n.Target:
			out = append(out, Change{n.Path, Metadata})
		case p.SHA256 != n.SHA256 || p.Skipped != n.Skipped || (n.Type == TypeFile && p.Size != n.Size):
			out = append(out, Change{n.Path, Modified})
		}
	}
	for _, e := range old.Entries {
		if !seen[e.Path] {
			out = append(out, Change{e.Path, Removed})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

var errNotRegular = errors.New("not a regular file")
