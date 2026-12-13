// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package quota keeps each kind of stored data inside its own disk share and
// keeps the disk from ever filling (S-0047, BK-OP10..OP19).
//
// Rules, in order:
//
//  1. Each kind rotates its own oldest whole files until it fits its quota.
//     The newest file of a kind is never removed: a writer may hold it open.
//  2. A kind with a minimum retention (the audit trail, 400 days) never loses
//     a file younger than that. Over its quota it keeps growing into the
//     unused share of the others.
//  3. When free space drops below the final reserve, the disposable kinds,
//     in the configured order, give up their oldest files beyond their quota
//     until the reserve is back.
//  4. If that is still not enough, packet capture is paused (a flag file the
//     writer honours) and a critical event says retention is at risk. The
//     reserve itself is never spent by this package.
//
// Only regular files directly inside each kind's directory are considered;
// symbolic links and subdirectories are skipped, and removal goes through an
// os.Root so a name can never leave that directory.
package quota

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Day is 24 hours, the unit the console shows retention in.
const Day = 24 * time.Hour

// Kind is one kind of data and where it lives.
type Kind struct {
	Name         string
	Dir          string
	Pattern      string        // glob on file names; "" means every regular file
	Quota        int64         // bytes
	MinRetention time.Duration // 0: may rotate at any age
	WarnDays     float64       // alert when the quota covers fewer days than this; 0: MinRetention or 7 days
	MeasureOnly  bool          // database files: measured and alarmed, never removed (BK-LG01)
}

func (k Kind) warnDays() float64 {
	if k.WarnDays > 0 {
		return k.WarnDays
	}
	if k.MinRetention > 0 {
		return k.MinRetention.Hours() / 24
	}
	return 7
}

// file is one stored file of a kind.
type file struct {
	name  string
	size  int64
	mtime time.Time
}

// Status is what the console and the alerts read for one kind. Content is
// never part of it: only sizes and dates.
type Status struct {
	Kind             string    `json:"kind"`
	Bytes            int64     `json:"bytes"`
	Quota            int64     `json:"quota"`
	Files            int       `json:"files"`
	Oldest           time.Time `json:"oldest,omitempty"` // oldest record still present
	OldestExact      bool      `json:"oldest_exact"`     // read from the record, not the file date
	Newest           time.Time `json:"newest,omitempty"` // last write
	RatePerDay       int64     `json:"rate_per_day"`     // bytes written per day, measured
	CoverDays        float64   `json:"cover_days"`       // days the quota holds at that rate; 0 unknown
	MinRetentionDays int       `json:"min_retention_days,omitempty"`
	MeasureOnly      bool      `json:"measure_only,omitempty"`
	OverQuota        bool      `json:"over_quota"`
	LowRetention     bool      `json:"low_retention"`
	Missing          bool      `json:"missing,omitempty"` // directory absent: kind not installed here
}

// Event is something the caller must audit and may alert on.
type Event struct {
	Type   string    `json:"type"` // rotated | gave | retention-at-risk | pcap-paused | pcap-resumed | reserve-low
	Kind   string    `json:"kind,omitempty"`
	File   string    `json:"file,omitempty"`
	Bytes  int64     `json:"bytes,omitempty"`
	Oldest time.Time `json:"oldest,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Manager enforces quotas over a set of kinds on one filesystem.
type Manager struct {
	Kinds     []Kind
	GiveOrder []string // disposable kinds, first gives first
	Reserve   int64    // final reserve in bytes; never spent
	PauseFlag string   // path of the pcap pause flag file; "" disables pausing
	PcapKind  string   // kind whose writer honours the flag (default "pcap")
	Free      func() (int64, error)
	Now       func() time.Time
}

// Snapshot is the outcome of one pass.
type Snapshot struct {
	At         time.Time `json:"at"`
	Kinds      []Status  `json:"kinds"`
	Free       int64     `json:"free"`
	Reserve    int64     `json:"reserve"`
	PcapPaused bool      `json:"pcap_paused"`
	AtRisk     bool      `json:"retention_at_risk"`
	ReserveLow bool      `json:"reserve_low"`
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func match(pattern, name string) bool {
	if pattern == "" {
		return true
	}
	ok, err := filepath.Match(pattern, name)
	return err == nil && ok
}

// list returns the kind's regular files, oldest first. A missing directory
// is reported, not created.
func list(k Kind) ([]file, bool, error) {
	ents, err := os.ReadDir(k.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	var out []file
	for _, e := range ents {
		if !e.Type().IsRegular() || !match(k.Pattern, e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue // vanished between listing and stat
		}
		out = append(out, file{e.Name(), info.Size(), info.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].mtime.Equal(out[j].mtime) {
			return out[i].name < out[j].name
		}
		return out[i].mtime.Before(out[j].mtime)
	})
	return out, false, nil
}

// firstRecordTime reads the time of the first JSON line of a file, when the
// kind writes JSON lines with a "ts", "time" or "timestamp" field. Only the
// time field is decoded; nothing else of the record is kept.
func firstRecordTime(root *os.Root, name string) (time.Time, bool) {
	f, err := root.Open(name)
	if err != nil {
		return time.Time{}, false
	}
	defer func() { _ = f.Close() }()
	br := bufio.NewReaderSize(io.LimitReader(f, 64<<10), 64<<10)
	ln, err := br.ReadSlice('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return time.Time{}, false
	}
	var rec struct {
		TS        string `json:"ts"`
		Time      string `json:"time"`
		Timestamp string `json:"timestamp"`
	}
	if json.Unmarshal(ln, &rec) != nil {
		return time.Time{}, false
	}
	for _, v := range []string{rec.TS, rec.Time, rec.Timestamp} {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

type kindState struct {
	k       Kind
	files   []file
	bytes   int64
	missing bool
	root    *os.Root
}

func (s *kindState) remove(f file) error {
	// Re-check through the root: still a regular file of that name.
	info, err := s.root.Lstat(f.name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("quota: %s deixou de ser arquivo comum", f.name)
	}
	if err := s.root.Remove(f.name); err != nil {
		return err
	}
	s.files = s.files[1:]
	s.bytes -= f.size
	return nil
}

// deletable says whether the oldest file of a kind may go now.
func (s *kindState) deletable(now time.Time) bool {
	if s.k.MeasureOnly || len(s.files) < 2 {
		return false
	}
	if s.k.MinRetention > 0 && now.Sub(s.files[0].mtime) < s.k.MinRetention {
		return false
	}
	return true
}

// Enforce makes one pass: rotate each kind into its quota, defend the final
// reserve, pause or resume packet capture, and report every kind.
func (m *Manager) Enforce() (Snapshot, []Event, error) {
	now := m.now()
	snap := Snapshot{At: now.UTC(), Reserve: m.Reserve}
	var events []Event
	states := map[string]*kindState{}
	var order []*kindState
	defer func() {
		for _, s := range order {
			if s.root != nil {
				_ = s.root.Close()
			}
		}
	}()
	for _, k := range m.Kinds {
		fs, missing, err := list(k)
		if err != nil {
			return snap, events, fmt.Errorf("quota: %s: %w", k.Name, err)
		}
		s := &kindState{k: k, files: fs, missing: missing}
		for _, f := range fs {
			s.bytes += f.size
		}
		if !missing {
			if s.root, err = os.OpenRoot(k.Dir); err != nil {
				return snap, events, fmt.Errorf("quota: %s: %w", k.Name, err)
			}
		}
		states[k.Name] = s
		order = append(order, s)
	}

	// 1 and 2: each kind into its own quota, never below its retention.
	for _, s := range order {
		for s.bytes > s.k.Quota && s.deletable(now) {
			f := s.files[0]
			if err := s.remove(f); err != nil {
				return snap, events, fmt.Errorf("quota: %s: %w", s.k.Name, err)
			}
			events = append(events, Event{Type: "rotated", Kind: s.k.Name, File: f.name, Bytes: f.size, Oldest: f.mtime.UTC()})
		}
	}

	// 3: the final reserve.
	free, err := m.Free()
	if err != nil {
		return snap, events, fmt.Errorf("quota: espaço livre: %w", err)
	}
	for _, name := range m.GiveOrder {
		s := states[name]
		if s == nil || s.k.MinRetention > 0 || s.k.MeasureOnly {
			continue
		}
		for free < m.Reserve && len(s.files) > 1 {
			f := s.files[0]
			if err := s.remove(f); err != nil {
				return snap, events, fmt.Errorf("quota: %s: %w", name, err)
			}
			free += f.size
			events = append(events, Event{Type: "gave", Kind: name, File: f.name, Bytes: f.size, Oldest: f.mtime.UTC(),
				Detail: "cedeu espaço para manter a reserva final do disco"})
		}
	}
	snap.Free = free

	// 4: still short: pause capture and say retention is at risk.
	short := free < m.Reserve
	snap.ReserveLow = short
	paused := m.pauseFlagSet()
	switch {
	case short:
		events = append(events, Event{Type: "reserve-low", Bytes: m.Reserve - free,
			Detail: "espaço livre abaixo da reserva final mesmo depois de girar os tipos descartáveis"})
		events = append(events, Event{Type: "retention-at-risk",
			Detail: "o disco não comporta mais dados sem apagar registros dentro da retenção mínima"})
		snap.AtRisk = true
		if !paused && m.PauseFlag != "" {
			if err := m.setPause(true); err != nil {
				return snap, events, err
			}
			paused = true
			events = append(events, Event{Type: "pcap-paused", Kind: m.pcapKind()})
		}
	case paused && free >= m.Reserve+m.Reserve/10:
		// Resume only with 10% of headroom above the reserve, so it does not flap.
		if err := m.setPause(false); err != nil {
			return snap, events, err
		}
		paused = false
		events = append(events, Event{Type: "pcap-resumed", Kind: m.pcapKind()})
	}
	snap.PcapPaused = paused

	for _, s := range order {
		st := m.status(s, now)
		if st.LowRetention && st.MinRetentionDays > 0 {
			snap.AtRisk = true
		}
		snap.Kinds = append(snap.Kinds, st)
	}
	return snap, events, nil
}

func (m *Manager) pcapKind() string {
	if m.PcapKind != "" {
		return m.PcapKind
	}
	return "pcap"
}

func (m *Manager) pauseFlagSet() bool {
	if m.PauseFlag == "" {
		return false
	}
	_, err := os.Lstat(m.PauseFlag)
	return err == nil
}

func (m *Manager) setPause(on bool) error {
	if !on {
		if err := os.Remove(m.PauseFlag); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	f, err := os.OpenFile(m.PauseFlag, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintf(f, "%s espaço abaixo da reserva final\n", m.now().UTC().Format(time.RFC3339))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

func (m *Manager) status(s *kindState, now time.Time) Status {
	st := Status{Kind: s.k.Name, Bytes: s.bytes, Quota: s.k.Quota, Files: len(s.files), Missing: s.missing,
		MinRetentionDays: int(s.k.MinRetention / Day), MeasureOnly: s.k.MeasureOnly}
	st.OverQuota = s.bytes > s.k.Quota
	if len(s.files) == 0 {
		return st
	}
	first := s.files[0]
	st.Newest = s.files[len(s.files)-1].mtime.UTC()
	if t, ok := firstRecordTime(s.root, first.name); ok {
		st.Oldest, st.OldestExact = t.UTC(), true
	} else {
		st.Oldest = first.mtime.UTC() // the file's last write: its first record is at least this old
	}
	span := now.Sub(st.Oldest)
	if span >= time.Hour && s.bytes > 0 {
		days := span.Hours() / 24
		st.RatePerDay = int64(float64(s.bytes) / days)
		if st.RatePerDay > 0 {
			st.CoverDays = float64(s.k.Quota) / float64(st.RatePerDay)
			st.LowRetention = st.CoverDays < s.k.warnDays()
		}
	}
	return st
}
