// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package spool keeps envelopes on disk until the collector acknowledges
// them, within a size cap; when full it drops the oldest (BK-N24).
package spool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// DefaultCap is 256 MiB (BK-N22).
const DefaultCap = 256 << 20

// ErrTooLarge is returned for an envelope larger than the whole spool.
var ErrTooLarge = errors.New("spool: envelope larger than the spool")

// Spool is a directory of numbered files.
type Spool struct {
	mu      sync.Mutex
	dir     string
	cap     int64
	ids     []uint64
	sizes   map[uint64]int64
	total   int64
	next    uint64
	dropped int64
}

// Open loads an existing spool directory or creates it (mode 0700).
func Open(dir string, capBytes int64) (*Spool, error) {
	if capBytes <= 0 {
		capBytes = DefaultCap
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Spool{dir: dir, cap: capBytes, sizes: map[uint64]int64{}, next: 1}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".env") {
			continue
		}
		id, err := strconv.ParseUint(strings.TrimSuffix(name, ".env"), 10, 64)
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		s.ids = append(s.ids, id)
		s.sizes[id] = info.Size()
		s.total += info.Size()
		if id >= s.next {
			s.next = id + 1
		}
	}
	sort.Slice(s.ids, func(i, j int) bool { return s.ids[i] < s.ids[j] })
	return s, nil
}

func (s *Spool) path(id uint64) string { return filepath.Join(s.dir, fmt.Sprintf("%020d.env", id)) }

// Put stores b, dropping the oldest envelopes when needed.
func (s *Spool) Put(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := int64(len(b))
	if n > s.cap {
		return ErrTooLarge
	}
	for s.total+n > s.cap && len(s.ids) > 0 {
		s.remove(s.ids[0])
		s.dropped++
	}
	id := s.next
	tmp := s.path(id) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o da escrita
		return err
	}
	if err := os.Rename(tmp, s.path(id)); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o do rename
		return err
	}
	s.next++
	s.ids = append(s.ids, id)
	s.sizes[id] = n
	s.total += n
	return nil
}

func (s *Spool) remove(id uint64) {
	// Arquivo que não sai fica órfão no disco, mas a conta do teto já o descarta: o spool nunca
	// passa do limite por causa dele, e Open recalcula a partir do diretório no próximo início.
	_ = os.Remove(s.path(id))
	s.total -= s.sizes[id]
	delete(s.sizes, id)
	for i, v := range s.ids {
		if v == id {
			s.ids = append(s.ids[:i], s.ids[i+1:]...)
			break
		}
	}
}

// Oldest returns the oldest envelope not yet acknowledged.
func (s *Spool) Oldest() (uint64, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.ids) > 0 {
		id := s.ids[0]
		b, err := os.ReadFile(s.path(id))
		if err == nil {
			return id, b, true
		}
		s.remove(id)
	}
	return 0, nil, false
}

// Ack removes an envelope the collector accepted.
func (s *Spool) Ack(id uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sizes[id]; !ok {
		return fmt.Errorf("spool: unknown id %d", id)
	}
	s.remove(id)
	return nil
}

// Len is the number of envelopes waiting.
func (s *Spool) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.ids)
}

// Dropped counts envelopes dropped since Open.
func (s *Spool) Dropped() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}
