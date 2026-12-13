// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package collectorlog

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// maxLine is the longest line kept; a longer one is skipped as bad.
const maxLine = 64 << 10

// Status is what the console says about its source.
type Status struct {
	Path     string    `json:"path"`
	Readable bool      `json:"readable"`
	LastRead time.Time `json:"last_read"`
	Error    string    `json:"error,omitempty"`
}

// Tailer follows the collector's -out file read-only: at start FILE.1 then
// FILE, then whatever is appended. It keeps the open file across the
// collector's rotation, so lines written just before a rename are not lost,
// and starts over when the file is truncated.
type Tailer struct {
	path  string
	store *Store

	mu      sync.Mutex
	f       *os.File
	off     int64
	partial []byte
	skip    bool // inside a line longer than maxLine
	started bool
	status  Status
}

// NewTailer returns a tailer of path into store.
func NewTailer(path string, store *Store) *Tailer {
	p := filepath.Clean(path)
	return &Tailer{path: p, store: store, status: Status{Path: p}}
}

// Status returns the source status.
func (t *Tailer) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

// Run polls every interval until stop is closed.
func (t *Tailer) Run(interval time.Duration, stop <-chan struct{}) {
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		_ = t.Poll() // o erro fica no Status, que a console mostra
		select {
		case <-stop:
			return
		case <-tk.C:
		}
	}
}

// Poll reads what is new.
func (t *Tailer) Poll() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	err := t.poll()
	t.status.LastRead = time.Now().UTC()
	t.status.Readable = err == nil
	t.status.Error = ""
	if err != nil {
		t.status.Error = errText(err)
	}
	return err
}

func errText(err error) string {
	if os.IsNotExist(err) {
		return "not_found"
	}
	if os.IsPermission(err) {
		return "permission_denied"
	}
	return "unreadable"
}

func (t *Tailer) poll() error {
	if !t.started {
		t.started = true
		if old, err := os.Open(t.path + ".1"); err == nil {
			t.drain(old)
			_ = old.Close() // só leitura
			t.partial, t.skip = nil, false
		}
	}
	if t.f != nil {
		t.drain(t.f)
		cur, err := os.Stat(t.path)
		open, oerr := t.f.Stat()
		switch {
		case err != nil || oerr != nil || !os.SameFile(cur, open):
			_ = t.f.Close() // rotated or gone: the old file is fully read
			t.f, t.off, t.partial, t.skip = nil, 0, nil, false
		case cur.Size() < t.off: // truncated in place
			t.off, t.partial, t.skip = 0, nil, false
			if _, err := t.f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			t.drain(t.f)
		default:
			return nil
		}
	}
	f, err := os.Open(t.path)
	if err != nil {
		return err
	}
	t.f, t.off = f, 0
	t.drain(f)
	return nil
}

func (t *Tailer) drain(f *os.File) {
	buf := make([]byte, 32<<10)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			if f == t.f {
				t.off += int64(n)
			}
			t.feed(buf[:n])
		}
		if err != nil || n == 0 {
			return
		}
	}
}

func (t *Tailer) feed(b []byte) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			if !t.skip {
				t.partial = append(t.partial, b...)
				if len(t.partial) > maxLine {
					t.partial, t.skip = nil, true
				}
			}
			return
		}
		if t.skip {
			t.skip = false
			t.store.Apply(nil) // counted as a bad line
		} else {
			line := append(t.partial, b[:i]...)
			t.partial = nil
			if len(bytes.TrimSpace(line)) > 0 {
				t.store.Apply(line)
			}
		}
		b = b[i+1:]
	}
}
