// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package rotfile is an append-only log file that rotates itself by size
// and age (S-0055, BK-LG02). The current file keeps its name; a full one is
// renamed to NAME.YYYYMMDDTHHMMSS.nnnnnnnnnZ and a new one is created in its
// place, so a follower that watches the name (ingest.Tail) reads the rest of
// the old file and goes on in the new one. Rotation happens only between
// lines, so a line is never split across two files. Removing old files is
// the disk quota's job (possessio-ops), not this package's, unless the caller
// sets Keep: a feed whose only reader follows it live has no use for old files.
package rotfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// File is safe for concurrent use.
type File struct {
	path    string
	max     int64
	maxAge  time.Duration
	now     func() time.Time
	mu      sync.Mutex
	f       *os.File
	size    int64
	opened  time.Time
	lineEnd bool // the last byte written was '\n' (or nothing was written)
	// Rotations counts rotations since Open.
	Rotations int
	// Keep, when positive, is how many rotated files stay after a rotation; set it before the first Write.
	Keep int
}

// Open opens path for appending (mode 0600). maxBytes <= 0 disables the size
// limit; maxAge <= 0 disables the age limit.
func Open(path string, maxBytes int64, maxAge time.Duration, now func() time.Time) (*File, error) {
	if now == nil {
		now = time.Now
	}
	r := &File{path: filepath.Clean(path), max: maxBytes, maxAge: maxAge, now: now}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *File) open() error {
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f, r.size, r.lineEnd = f, st.Size(), true
	r.opened = st.ModTime()
	if st.Size() == 0 {
		r.opened = r.now()
	}
	return nil
}

func (r *File) due() bool {
	if r.size == 0 || !r.lineEnd {
		return false
	}
	if r.max > 0 && r.size >= r.max {
		return true
	}
	return r.maxAge > 0 && r.now().Sub(r.opened) >= r.maxAge
}

// rotate renames the current file and opens a new one. If the rename fails
// it keeps writing to the current file: losing lines is worse than a large
// file, and the disk quota still sees it.
func (r *File) rotate() error {
	if err := r.f.Sync(); err != nil {
		return err
	}
	dst := r.path + "." + r.now().UTC().Format("20060102T150405.000000000Z")
	if err := os.Rename(r.path, dst); err != nil {
		return err
	}
	old := r.f
	r.f = nil
	cerr := old.Close()
	r.Rotations++
	r.prune()
	if err := r.open(); err != nil {
		return errors.Join(cerr, err)
	}
	return cerr
}

// prune removes the rotated files beyond Keep, oldest first; the name sorts by time. One that cannot be removed is
// tried again at the next rotation.
func (r *File) prune() {
	if r.Keep <= 0 {
		return
	}
	dir, base := filepath.Dir(r.path), filepath.Base(r.path)+"."
	es, err := os.ReadDir(dir) // sorted by name
	if err != nil {
		return
	}
	var old []string
	for _, e := range es {
		stamp, ok := strings.CutPrefix(e.Name(), base)
		if _, err := time.Parse("20060102T150405.000000000Z", stamp); ok && err == nil && e.Type().IsRegular() {
			old = append(old, e.Name())
		}
	}
	for len(old) > r.Keep {
		_ = os.Remove(filepath.Join(dir, old[0]))
		old = old[1:]
	}
}

// Write appends p. Rotation is checked before the write, at a line boundary.
func (r *File) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return 0, os.ErrClosed
	}
	var rerr error
	if r.due() {
		rerr = r.rotate()
		if r.f == nil { // reopen failed after the rename: try once more, else fail the write
			if err := r.open(); err != nil {
				return 0, errors.Join(rerr, err)
			}
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	if n > 0 {
		r.lineEnd = p[n-1] == '\n'
	}
	if err == nil && rerr != nil {
		// The line is written; the failed rotation is reported once.
		return n, nil
	}
	return n, err
}

// Close closes the current file.
func (r *File) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
