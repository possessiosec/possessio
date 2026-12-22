// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Store keeps the versions of the policy on the edge machine (BK-CP50..CP54):
//
//	<dir>/versions/<n>.json   every approved version, never rewritten
//	<dir>/current             the number of the version in force
//	<dir>/history.jsonl       who approved or rolled back what, each line chained to the previous by SHA-256
//
// Only the operator writes it, with `possessio-csp approve` and `possessio-csp rollback`; possessio-csp serve only
// reads it. Nothing learned from traffic is ever written here by the server (BK-CP43).
type Store struct{ Dir string }

// HistoryEntry is one line of history.jsonl.
type HistoryEntry struct {
	Time    time.Time `json:"t"`
	Action  string    `json:"action"` // approve | rollback
	Version int       `json:"version"`
	From    int       `json:"from"`
	By      string    `json:"by"`
	Reason  string    `json:"reason"`
	SHA256  string    `json:"sha256"` // of versions/<version>.json
	Prev    string    `json:"prev"`   // SHA-256 of the previous line, "" for the first
}

// ErrStore marks a store that cannot be used as is.
var ErrStore = errors.New("csp: policy store")

// decodeStrict decodes one JSON object: first through the strict parser (no duplicate member, no trailing data,
// valid UTF-8, bounded depth), then into v without unknown fields.
func decodeStrict(raw []byte, v any) error {
	if _, err := jsonstrict.ParseObject(string(raw)); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// DecodeStrict is decodeStrict for the commands and the console that read files of possessio-csp.
func DecodeStrict(raw []byte, v any) error { return decodeStrict(raw, v) }

// DecodeEvent reads one line of the event log strictly (BK-CP60).
func DecodeEvent(line []byte) (Event, error) {
	var e Event
	err := decodeStrict(bytes.TrimSpace(line), &e)
	return e, err
}

func (s Store) path(parts ...string) string {
	return filepath.Join(append([]string{filepath.Clean(s.Dir)}, parts...)...)
}

// CurrentVersion is the number in <dir>/current.
func (s Store) CurrentVersion() (int, error) {
	raw, err := os.ReadFile(s.path("current")) // diretório do operador (flag)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%w: current %q", ErrStore, strings.TrimSpace(string(raw)))
	}
	return n, nil
}

// Load reads a version and checks that its number matches the file name.
func (s Store) Load(version int) (*Policy, []byte, error) {
	raw, err := os.ReadFile(s.path("versions", strconv.Itoa(version)+".json")) // número inteiro, não vem do cliente
	if err != nil {
		return nil, nil, err
	}
	p, err := ParsePolicy(raw)
	if err != nil {
		return nil, nil, err
	}
	if p.Version != version {
		return nil, nil, fmt.Errorf("%w: versions/%d.json declares version %d", ErrStore, version, p.Version)
	}
	return p, raw, nil
}

// Current loads the version in force and checks it against the history: the version must be the top of the
// replayed history and its file must have the digest recorded when it was approved (BK-CP53). A file edited in
// place, or a `current` pointing elsewhere, is refused.
func (s Store) Current() (*Policy, error) {
	n, err := s.CurrentVersion()
	if err != nil {
		return nil, err
	}
	p, raw, err := s.Load(n)
	if err != nil {
		return nil, err
	}
	h, err := s.History()
	if err != nil {
		return nil, err
	}
	st := stack(h)
	if len(st) == 0 || st[len(st)-1] != n {
		return nil, fmt.Errorf("%w: current %d is not the version the history puts in force", ErrStore, n)
	}
	sum := sha256.Sum256(raw)
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].Version == n {
			if h[i].SHA256 != hex.EncodeToString(sum[:]) {
				return nil, fmt.Errorf("%w: versions/%d.json changed after approval", ErrStore, n)
			}
			return p, nil
		}
	}
	return nil, fmt.Errorf("%w: version %d has no history entry", ErrStore, n)
}

// History reads history.jsonl and verifies the chain.
func (s Store) History() ([]HistoryEntry, error) {
	f, err := os.Open(s.path("history.jsonl")) // diretório do operador (flag)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	var out []HistoryEntry
	prev := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Bytes()
		var e HistoryEntry
		if err := decodeStrict(line, &e); err != nil {
			return out, fmt.Errorf("%w: history line %d: %v", ErrStore, len(out)+1, err)
		}
		if e.Prev != prev {
			return out, fmt.Errorf("%w: history chain broken at line %d", ErrStore, len(out)+1)
		}
		h := sha256.Sum256(line)
		prev = hex.EncodeToString(h[:])
		out = append(out, e)
	}
	return out, sc.Err()
}

// stack replays the history: approve pushes, rollback pops. The top is the version in force.
func stack(h []HistoryEntry) []int {
	var st []int
	for _, e := range h {
		switch e.Action {
		case "approve":
			st = append(st, e.Version)
		case "rollback":
			if len(st) > 0 {
				st = st[:len(st)-1]
			}
		}
	}
	return st
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s Store) appendHistory(e HistoryEntry, h []HistoryEntry) error {
	if len(h) > 0 {
		raw, err := os.ReadFile(s.path("history.jsonl")) // diretório do operador (flag)
		if err != nil {
			return err
		}
		lines := bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n"))
		sum := sha256.Sum256(lines[len(lines)-1])
		e.Prev = hex.EncodeToString(sum[:])
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.path("history.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func checkWho(by, reason string) error {
	if strings.TrimSpace(by) == "" || strings.TrimSpace(reason) == "" {
		return fmt.Errorf("%w: who and why are required", ErrStore)
	}
	if strings.ContainsAny(by+reason, "\r\n") {
		return fmt.Errorf("%w: who and why are one line each", ErrStore)
	}
	return nil
}

// Approve validates a policy file, stores it as the next version and makes it the version in force. The version
// number in the file is ignored and replaced (BK-CP51).
func (s Store) Approve(raw []byte, by, reason string, now time.Time) (int, error) {
	return s.ApproveFrom(-1, raw, by, reason, now)
}

// ApproveFrom is Approve only while version from is still in force (0: empty store, -1: any). The automatic writers
// use it: what they computed from one version never replaces a decision the operator took in between.
func (s Store) ApproveFrom(from int, raw []byte, by, reason string, now time.Time) (int, error) {
	if err := checkWho(by, reason); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(s.path("versions"), 0o750); err != nil {
		return 0, err
	}
	unlock, err := lockFile(s.path(".lock"))
	if err != nil {
		return 0, err
	}
	defer unlock()
	var p Policy
	if err := decodeStrict(raw, &p); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	h, err := s.History()
	if err != nil {
		return 0, err
	}
	inForce := 0
	if st := stack(h); len(st) > 0 {
		inForce = st[len(st)-1]
	}
	if from >= 0 && from != inForce {
		return 0, ErrMoved
	}
	next := 1
	for _, e := range h {
		if e.Version >= next {
			next = e.Version + 1
		}
	}
	p.Version = next
	out, err := json.MarshalIndent(&p, "", "  ")
	if err != nil {
		return 0, err
	}
	if _, err := ParsePolicy(out); err != nil {
		return 0, err
	}
	vp := s.path("versions", strconv.Itoa(next)+".json")
	if _, err := os.Stat(vp); err == nil {
		return 0, fmt.Errorf("%w: versions/%d.json already exists", ErrStore, next)
	}
	if err := writeAtomic(vp, append(out, '\n'), 0o600); err != nil {
		return 0, err
	}
	sum := sha256.Sum256(append(out, '\n'))
	if err := s.appendHistory(HistoryEntry{Time: now.UTC(), Action: "approve", Version: next, From: inForce, By: by,
		Reason: reason, SHA256: hex.EncodeToString(sum[:])}, h); err != nil {
		return 0, err
	}
	return next, writeAtomic(s.path("current"), []byte(strconv.Itoa(next)+"\n"), 0o600)
}

// Rollback returns to the version that was in force before the current one (BK-CP52).
func (s Store) Rollback(by, reason string, now time.Time) (int, error) {
	if err := checkWho(by, reason); err != nil {
		return 0, err
	}
	unlock, err := lockFile(s.path(".lock"))
	if err != nil {
		return 0, err
	}
	defer unlock()
	h, err := s.History()
	if err != nil {
		return 0, err
	}
	st := stack(h)
	if len(st) < 2 {
		return 0, fmt.Errorf("%w: no earlier version to return to", ErrStore)
	}
	cur, prev := st[len(st)-1], st[len(st)-2]
	_, raw, err := s.Load(prev)
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(raw)
	if err := s.appendHistory(HistoryEntry{Time: now.UTC(), Action: "rollback", Version: prev, From: cur, By: by,
		Reason: reason, SHA256: hex.EncodeToString(sum[:])}, h); err != nil {
		return 0, err
	}
	return prev, writeAtomic(s.path("current"), []byte(strconv.Itoa(prev)+"\n"), 0o600)
}
