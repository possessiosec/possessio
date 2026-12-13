// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one line of the possessio-csp log (JSONL, BK-CP60). The console and the candidate generator read it.
type Event struct {
	Time      time.Time  `json:"t"`
	Event     string     `json:"event"`
	App       string     `json:"app,omitempty"`
	Route     string     `json:"route,omitempty"`
	Version   int        `json:"version,omitempty"`
	Path      string     `json:"path,omitempty"`
	Digest    string     `json:"digest,omitempty"`
	Refused   bool       `json:"refused,omitempty"`
	Items     []Item     `json:"items,omitempty"`
	Violation *Violation `json:"violation,omitempty"`
	Count     int        `json:"count,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

// Sink writes events as JSON lines to a file with a size cap: past maxBytes the file is renamed to <name>.1
// (replacing the previous one) and a new file starts. Write never fails the request path; a write error is counted.
type Sink struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
	w        io.Writer // tests
	Errors   int
}

// OpenSink opens (or creates, mode 0640) the log file.
func OpenSink(path string, maxBytes int64) (*Sink, error) {
	s := &Sink{path: filepath.Clean(path), maxBytes: maxBytes}
	if err := s.open(); err != nil {
		return nil, err
	}
	return s, nil
}

// WriterSink writes to w without a cap (tests, stdout).
func WriterSink(w io.Writer) *Sink { return &Sink{w: w} }

func (s *Sink) open() error {
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // caminho do operador (flag)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	s.f, s.size = f, st.Size()
	return nil
}

// Write appends one event.
func (s *Sink) Write(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		s.mu.Lock()
		s.Errors++
		s.mu.Unlock()
		return
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w != nil {
		if _, err := s.w.Write(b); err != nil {
			s.Errors++
		}
		return
	}
	if s.maxBytes > 0 && s.size+int64(len(b)) > s.maxBytes {
		if err := s.rotate(); err != nil {
			s.Errors++
			return
		}
	}
	n, err := s.f.Write(b)
	s.size += int64(n)
	if err != nil {
		s.Errors++
	}
}

func (s *Sink) rotate() error {
	if err := s.f.Close(); err != nil {
		return err
	}
	if err := os.Rename(s.path, s.path+".1"); err != nil {
		return fmt.Errorf("rotate: %w", err)
	}
	return s.open()
}

// Close closes the file.
func (s *Sink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	return s.f.Close()
}
