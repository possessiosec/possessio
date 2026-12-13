// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Marks remembers who touched a decoy (BK-Y26): session, device and address keys, for a while. A shared store
// (several edge instances) implements the same two calls.
type Marks interface {
	Mark(keys []string, ttl time.Duration)
	Marked(keys []string) bool
}

// MemoryMarks is the in-process store, bounded.
type MemoryMarks struct {
	mu    sync.Mutex
	m     map[string]time.Time
	max   int
	clock func() time.Time
}

// NewMemoryMarks keeps up to max keys.
func NewMemoryMarks(max int, clock func() time.Time) *MemoryMarks {
	if max < 1 {
		max = 100_000
	}
	return &MemoryMarks{m: map[string]time.Time{}, max: max, clock: clock}
}

// Mark records the keys until now+ttl.
func (s *MemoryMarks) Mark(keys []string, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	for _, k := range keys {
		if _, ok := s.m[k]; !ok && len(s.m) >= s.max {
			s.evict(now)
		}
		s.m[k] = now.Add(ttl)
	}
}

// evict drops the expired keys, and the one closest to expiry when none has expired.
func (s *MemoryMarks) evict(now time.Time) {
	var oldest string
	var at time.Time
	for k, t := range s.m {
		if !now.Before(t) {
			delete(s.m, k)
			continue
		}
		if oldest == "" || t.Before(at) {
			oldest, at = k, t
		}
	}
	if len(s.m) >= s.max && oldest != "" {
		delete(s.m, oldest)
	}
}

// Marked says whether any key is marked and still valid.
func (s *MemoryMarks) Marked(keys []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	for _, k := range keys {
		if t, ok := s.m[k]; ok {
			if now.Before(t) {
				return true
			}
			delete(s.m, k)
		}
	}
	return false
}

// Len is the number of keys held.
func (s *MemoryMarks) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Exception is an origin or device that trips decoys only in log mode (BK-Y27): a contracted test or monitoring.
// Every entry has an owner and an expiry.
type Exception struct {
	CIDR   string    `json:"cidr"`
	Device string    `json:"device"`
	Owner  string    `json:"owner"`
	Until  time.Time `json:"until"`
	prefix netip.Prefix
}

func (e *Exception) parse() bool {
	if strings.TrimSpace(e.Owner) == "" || e.Until.IsZero() || (e.CIDR == "") == (e.Device == "") {
		return false
	}
	if e.CIDR != "" {
		p, err := netip.ParsePrefix(e.CIDR)
		if err != nil {
			return false
		}
		e.prefix = p.Masked()
	}
	return true
}

func (e *Exception) matches(addr netip.Addr, device string, now time.Time) bool {
	if !now.Before(e.Until) {
		return false
	}
	if e.Device != "" {
		return device != "" && device == e.Device
	}
	return addr.IsValid() && e.prefix.Contains(addr.Unmap())
}
