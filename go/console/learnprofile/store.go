// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package learnprofile is the console side of the learning mode
// (sensor-learn.md, S-0051): it keeps what each possessio-tracer reported per
// application subject, decides whether the learning window is ready, builds
// the positive AppArmor profile and the command an administrator runs on the
// server. The console never writes to the server (S-0051):
// it checks and generates; the administrator applies.
//
// Every string here came from a host and stays untrusted (BK-N82): it is
// capped by the collector, rendered as text by the interface, and only
// reaches a profile through the quoting and refusals of profile.go.
package learnprofile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Limits of the store.
const (
	MaxHosts          = 1000
	MaxSubjectsByHost = 8
	MaxItems          = 20000 // per subject; beyond it the subject is marked overflowed
	MaxAlerts         = 50
	MaxEnforce        = 20
	MaxRoutines       = 100
	MaxInterruptions  = 50
)

// Item is one observation kept by the console.
type Item struct {
	Cat     string   `json:"cat"`
	Key     string   `json:"key"`
	Access  string   `json:"access,omitempty"`
	Sources []string `json:"sources"`
	Flag    string   `json:"flag,omitempty"`
	First   int64    `json:"first"` // unix seconds, as the host's audit clock said
	Last    int64    `json:"last"`
	Count   int      `json:"count"`
	Seen    int64    `json:"seen"` // unix seconds when the console first got it (BK-AP15: quiet period)
}

// Alert is a learn_alert as the console keeps it.
type Alert struct {
	Kind   string    `json:"kind"`
	Exe    string    `json:"exe,omitempty"`
	Argv   string    `json:"argv,omitempty"`
	Parent string    `json:"parent,omitempty"`
	Path   string    `json:"path,omitempty"`
	Source string    `json:"source"`
	Mode   string    `json:"mode,omitempty"`
	At     time.Time `json:"at"`
}

// Routine is a scheduled job of the subject's account.
type Routine struct {
	Source   string `json:"source"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
}

// Enforce is one enforce or rollback the tracer reported.
type Enforce struct {
	SHA256 string    `json:"sha256,omitempty"`
	Result string    `json:"result"`
	Reason string    `json:"reason,omitempty"`
	By     string    `json:"by,omitempty"`
	At     time.Time `json:"at"`
}

// Subject is one application under learning on one host.
type Subject struct {
	Host          string            `json:"host"`
	Tracer        string            `json:"tracer"`
	Name          string            `json:"name"`
	Exe           string            `json:"exe"`
	Attach        string            `json:"attach,omitempty"` // path or unit, as the tracer's configuration says (BK-AP32)
	UID           int               `json:"uid"`
	State         string            `json:"state"`
	Label         string            `json:"label,omitempty"`
	StateAt       time.Time         `json:"state_at"`
	LearningSince time.Time         `json:"learning_since"` // first status in "learning" (complain) (BK-AP15)
	Levels        map[string]string `json:"levels"`
	Interruptions []time.Time       `json:"interruptions"` // level lost or items dropped (BK-AP07, BK-AP14)
	Routines      []Routine         `json:"routines"`
	Alerts        []Alert           `json:"alerts"`
	Enforce       []Enforce         `json:"enforce"`
	Items         map[string]*Item  `json:"items"`
	Overflow      bool              `json:"overflow"`
	LastNew       time.Time         `json:"last_new"`
}

// Store keeps the subjects by tracer and name.
type Store struct {
	mu       sync.Mutex
	subjects map[string]*Subject // tracer + "\x00" + name
	lastSeq  map[string]uint64   // per tracer: lines already applied (restart of the console replays the log)
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{subjects: map[string]*Subject{}, lastSeq: map[string]uint64{}}
}

type wireItem struct {
	Cat    string `json:"cat"`
	Key    string `json:"key"`
	Access string `json:"access"`
	Source string `json:"source"`
	Flag   string `json:"flag"`
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
	Count  int    `json:"count"`
}

type wire struct {
	Subject string     `json:"subject"`
	Items   []wireItem `json:"items"`
	Dropped int        `json:"dropped"`
	Alert   *struct {
		Subject string `json:"subject"`
		Kind    string `json:"kind"`
		Exe     string `json:"exe"`
		Argv    string `json:"argv"`
		Parent  string `json:"parent"`
		Path    string `json:"path"`
		Source  string `json:"source"`
		Mode    string `json:"mode"`
	} `json:"alert"`
	Host     string `json:"host"`
	Subjects []struct {
		Name   string `json:"name"`
		Exe    string `json:"exe"`
		UID    int    `json:"uid"`
		State  string `json:"state"`
		Label  string `json:"label"`
		Attach string `json:"attach"`
	} `json:"subjects"`
	Levels   map[string]string `json:"levels"`
	Routines *[]struct {
		Subject  string `json:"subject"`
		Source   string `json:"source"`
		Schedule string `json:"schedule"`
		Command  string `json:"command"`
	} `json:"routines"`
	SHA256 string `json:"sha256"`
	Result string `json:"result"`
	Reason string `json:"reason"`
	By     string `json:"by"`
}

func (s *Store) subject(tracer, name string) *Subject {
	k := tracer + "\x00" + name
	if sub := s.subjects[k]; sub != nil {
		return sub
	}
	n := 0
	hosts := map[string]bool{}
	for _, sub := range s.subjects {
		hosts[sub.Tracer] = true
		if sub.Tracer == tracer {
			n++
		}
	}
	if n >= MaxSubjectsByHost || !hosts[tracer] && len(hosts) >= MaxHosts || name == "" {
		return nil
	}
	sub := &Subject{Tracer: tracer, Name: name, Items: map[string]*Item{}, Levels: map[string]string{}}
	s.subjects[k] = sub
	return sub
}

// Apply reads one learn_* line of the collector. seq orders the tracer's
// envelopes; restart says the tracer began a new chain.
func (s *Store) Apply(tracer, event string, seq uint64, restart bool, raw json.RawMessage, at time.Time) {
	var w wire
	if len(raw) == 0 || Decode(raw, &w, false) != nil { // the collector may add members; duplicates and trailing data are refused
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if restart {
		s.lastSeq[tracer] = 0
	}
	if seq != 0 && seq <= s.lastSeq[tracer] {
		return // already applied before the console restarted
	}
	if seq != 0 {
		s.lastSeq[tracer] = seq
	}
	switch event {
	case "learn_status":
		for _, x := range w.Subjects {
			sub := s.subject(tracer, x.Name)
			if sub == nil {
				continue
			}
			sub.Host, sub.Exe, sub.UID, sub.Label, sub.StateAt = w.Host, x.Exe, x.UID, x.Label, at
			if x.Attach == "unit" || x.Attach == "path" {
				sub.Attach = x.Attach
			}
			if x.State == "learning" && sub.State != "learning" {
				sub.LearningSince = at // the window counts only while every process is in the complain profile
			}
			if x.State != "learning" && x.State != "enforce" {
				sub.LearningSince = time.Time{}
			}
			sub.State = x.State
			lost := false
			sub.Levels = map[string]string{}
			for k, v := range w.Levels {
				sub.Levels[k] = v
				if v == "unreadable" || v == "silent_1h" || v == "lsm_disabled" {
					lost = true
				}
			}
			if lost {
				sub.interrupt(at)
			}
			if w.Routines != nil {
				sub.Routines = nil
				for _, r := range *w.Routines {
					if r.Subject == x.Name && len(sub.Routines) < MaxRoutines {
						sub.Routines = append(sub.Routines, Routine{Source: r.Source, Schedule: r.Schedule, Command: r.Command})
					}
				}
			}
		}
	case "learn_obs":
		sub := s.subject(tracer, w.Subject)
		if sub == nil {
			return
		}
		if w.Dropped > 0 {
			sub.interrupt(at)
		}
		for _, it := range w.Items {
			sub.add(it, at)
		}
	case "learn_alert":
		if w.Alert == nil {
			return
		}
		sub := s.subject(tracer, w.Alert.Subject)
		if sub == nil {
			return
		}
		a := w.Alert
		sub.Alerts = append(sub.Alerts, Alert{Kind: a.Kind, Exe: a.Exe, Argv: a.Argv, Parent: a.Parent, Path: a.Path, Source: a.Source, Mode: a.Mode, At: at})
		if len(sub.Alerts) > MaxAlerts {
			sub.Alerts = sub.Alerts[len(sub.Alerts)-MaxAlerts:]
		}
	case "learn_enforce":
		sub := s.subject(tracer, w.Subject)
		if sub == nil {
			return
		}
		sub.Enforce = append(sub.Enforce, Enforce{SHA256: w.SHA256, Result: w.Result, Reason: w.Reason, By: w.By, At: at})
		if len(sub.Enforce) > MaxEnforce {
			sub.Enforce = sub.Enforce[len(sub.Enforce)-MaxEnforce:]
		}
	}
}

func (sub *Subject) interrupt(at time.Time) {
	sub.Interruptions = append(sub.Interruptions, at)
	if len(sub.Interruptions) > MaxInterruptions {
		sub.Interruptions = sub.Interruptions[len(sub.Interruptions)-MaxInterruptions:]
	}
}

func (sub *Subject) add(it wireItem, at time.Time) {
	if it.Cat == "" || it.Key == "" {
		return
	}
	k := it.Cat + "\x00" + it.Key
	cur := sub.Items[k]
	if cur == nil {
		if len(sub.Items) >= MaxItems {
			sub.Overflow = true
			return
		}
		cur = &Item{Cat: it.Cat, Key: it.Key, First: it.First, Last: it.Last, Seen: at.Unix()}
		sub.Items[k] = cur
		sub.LastNew = at
	}
	cur.Count += it.Count
	cur.Access = mergeAccess(cur.Access, it.Access)
	if it.First != 0 && (cur.First == 0 || it.First < cur.First) {
		cur.First = it.First
	}
	if it.Last > cur.Last {
		cur.Last = it.Last
	}
	if it.Flag != "" && (cur.Flag == "" || cur.Flag == "unexpected_write") {
		cur.Flag = it.Flag
	}
	if it.Source != "" {
		has := false
		for _, s := range cur.Sources {
			has = has || s == it.Source
		}
		if !has && len(cur.Sources) < 4 {
			cur.Sources = append(cur.Sources, it.Source)
			sort.Strings(cur.Sources)
		}
	}
}

func mergeAccess(a, b string) string {
	set := map[byte]bool{}
	for _, s := range []string{a, b} {
		for i := 0; i < len(s); i++ {
			set[s[i]] = true
		}
	}
	var out []byte
	for _, c := range []byte("rwamklx") {
		if set[c] {
			out = append(out, c)
		}
	}
	return string(out)
}

// Summary is one subject in the list.
type Summary struct {
	Tracer        string    `json:"tracer"`
	Host          string    `json:"host"`
	Name          string    `json:"name"`
	Exe           string    `json:"exe"`
	State         string    `json:"state"`
	Items         int       `json:"items"`
	Alerts        int       `json:"alerts"`
	LastAlert     string    `json:"last_alert,omitempty"`
	LearningSince time.Time `json:"learning_since"`
	LastNew       time.Time `json:"last_new"`
}

// List returns every subject, sorted.
func (s *Store) List() []Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Summary, 0, len(s.subjects))
	for _, sub := range s.subjects {
		sm := Summary{Tracer: sub.Tracer, Host: sub.Host, Name: sub.Name, Exe: sub.Exe, State: sub.State, Items: len(sub.Items),
			Alerts: len(sub.Alerts), LearningSince: sub.LearningSince, LastNew: sub.LastNew}
		if n := len(sub.Alerts); n > 0 {
			sm.LastAlert = sub.Alerts[n-1].Kind
		}
		out = append(out, sm)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tracer != out[j].Tracer {
			return out[i].Tracer < out[j].Tracer
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Get returns a deep copy of one subject, or nil.
func (s *Store) Get(tracer, name string) *Subject {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := s.subjects[tracer+"\x00"+name]
	if sub == nil {
		return nil
	}
	b, err := json.Marshal(sub)
	if err != nil {
		return nil
	}
	var c Subject
	if Decode(b, &c, true) != nil {
		return nil
	}
	return &c
}

type saved struct {
	Subjects []*Subject        `json:"subjects"`
	LastSeq  map[string]uint64 `json:"last_seq"`
}

// Save writes the store atomically: the learning window is longer than the
// collector keeps its log, so the console keeps what it learned.
func (s *Store) Save(path string) error {
	s.mu.Lock()
	sv := saved{LastSeq: map[string]uint64{}}
	for k, v := range s.lastSeq {
		sv.LastSeq[k] = v
	}
	for _, sub := range s.subjects {
		sv.Subjects = append(sv.Subjects, sub)
	}
	b, err := json.Marshal(sv)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	p := filepath.Clean(path)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		_ = os.Remove(tmp) // limpeza; o erro que importa é o da escrita
		return err
	}
	return os.Rename(tmp, p)
}

// Load reads what Save wrote; a missing file is an empty store.
func (s *Store) Load(path string) error {
	b, err := os.ReadFile(filepath.Clean(path)) // arquivo do diretório de estado da console
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var sv saved
	if err := Decode(b, &sv, true); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sub := range sv.Subjects {
		if sub == nil || sub.Name == "" || sub.Tracer == "" {
			continue
		}
		if sub.Items == nil {
			sub.Items = map[string]*Item{}
		}
		if sub.Levels == nil {
			sub.Levels = map[string]string{}
		}
		s.subjects[sub.Tracer+"\x00"+sub.Name] = sub
	}
	for k, v := range sv.LastSeq {
		s.lastSeq[k] = v
	}
	return nil
}
