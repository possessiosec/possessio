// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

// Sessions live in memory and in the state directory (BK-CO34), so applying a
// change on the server, which recreates this container, does not sign anyone
// out. The file holds the SHA-256 of each cookie, never the cookie: reading it
// (or a copy of it) opens no session. It never enters the configuration
// backup. Anything wrong with it means nobody is signed in.

const (
	sessionsFile = "sessions.json"
	// sessionTouch is how often an active session's last use is written: a
	// recreated console counts at most this much extra idle time, never less.
	sessionTouch = time.Minute
	// sessionSkew tolerates a small clock step between two containers.
	sessionSkew = time.Minute
	// maxSessionsFile bounds what is read: maxSessions entries fit with room.
	maxSessionsFile = 1 << 20
)

type storedSession struct {
	ID       string    `json:"id"` // hex of the SHA-256 of the cookie
	Operator string    `json:"operator"`
	Passkeys string    `json:"passkeys"` // see operators.passkeySet
	Passkey  bool      `json:"passkey"`  // signed in with a passkey, not through the company
	Created  time.Time `json:"created"`
	Seen     time.Time `json:"seen"`
}

type storedSessions struct {
	Version  int             `json:"version"`
	Sessions []storedSession `json:"sessions"`
}

func (se *session) expired(now time.Time) bool {
	return now.Sub(se.seen) > SessionIdle || now.Sub(se.created) > SessionMax
}

// passkeySet identifies the passkeys an operator has now, empty for nobody. A
// session is good only while it is the same as at sign-in: any change of the
// operator's passkeys ends the sessions, whoever made it.
func (o *operators) passkeySet(name string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, op := range o.list {
		if op.Name != name {
			continue
		}
		ids := make([]string, 0, len(op.Credentials))
		for _, c := range op.Credentials {
			ids = append(ids, passkeyID(c.ID))
		}
		sort.Strings(ids)
		h := sha256.New()
		_, _ = h.Write(op.UserID) // a name taken again after a removal is another account
		for _, id := range ids {
			_, _ = io.WriteString(h, "\n"+id)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	return ""
}

// loadSessions reads what the previous container left; an error means none.
func (s *Server) loadSessions() error {
	b, err := readPrivate(s.ops.root, sessionsFile, maxSessionsFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var f storedSessions
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) || f.Version != 1 || len(f.Sessions) > maxSessions {
		return errors.New("console: sessions.json unreadable")
	}
	now := s.cfg.Now()
	// Everything or nothing: a bad entry further down must not leave the ones
	// above it signed in.
	loaded := map[string]*session{}
	for _, x := range f.Sessions {
		id, err := hex.DecodeString(x.ID)
		if err != nil || len(id) != sha256.Size {
			return errors.New("console: sessions.json unreadable")
		}
		se := &session{operator: x.Operator, passkeys: x.Passkeys, created: x.Created, seen: x.Seen, saved: x.Seen}
		if x.Passkey {
			se.passkeyAt = x.Created
		}
		if limit := now.Add(sessionSkew); se.created.After(limit) || se.seen.After(limit) || se.expired(now) {
			continue
		}
		// Within the skew, a time ahead counts as now: the limits never start later than this clock.
		if se.created.After(now) {
			se.created = now
		}
		if se.seen.After(now) {
			se.seen, se.saved = now, now
		}
		if x.Passkeys == "" || x.Passkeys != s.ops.passkeySet(x.Operator) {
			continue
		}
		loaded[string(id)] = se
	}
	for k, se := range loaded {
		s.sessions[k] = se
	}
	return nil
}

// saveSessions writes the table as it is now. When it cannot, it removes the
// file: a session ended here must not come back from an older one.
func (s *Server) saveSessions() {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	now := s.cfg.Now()
	f := storedSessions{Version: 1, Sessions: []storedSession{}}
	s.mu.Lock()
	for k, se := range s.sessions {
		if se.expired(now) {
			continue
		}
		se.saved = se.seen
		f.Sessions = append(f.Sessions, storedSession{ID: hex.EncodeToString([]byte(k)), Operator: se.operator, Passkeys: se.passkeys,
			Passkey: !se.passkeyAt.IsZero(), Created: se.created.UTC(), Seen: se.seen.UTC()})
	}
	s.mu.Unlock()
	sort.Slice(f.Sessions, func(i, j int) bool { return f.Sessions[i].ID < f.Sessions[j].ID })
	b, err := json.Marshal(f)
	if err == nil {
		err = writeState(s.ops.root, sessionsFile, b)
	}
	if err == nil {
		s.sessBad = false
		return
	}
	reason := "store"
	if rerr := s.ops.root.Remove(sessionsFile); rerr != nil && !os.IsNotExist(rerr) {
		reason = "store_and_remove"
	}
	if !s.sessBad { // one line until a write works again
		s.audit("sessions", "", "failed", reason)
	}
	s.sessBad = true
}

// endSessions drops the sessions match says and writes the table.
func (s *Server) endSessions(match func(*session) bool) {
	s.mu.Lock()
	for k, se := range s.sessions {
		if match(se) {
			delete(s.sessions, k)
		}
	}
	s.mu.Unlock()
	s.saveSessions()
}

// readPrivate reads a regular file of the state directory that only its owner
// can read or write, at most limit bytes. A file open to the group or to
// others is refused, not read: whoever loosened it may also have planted it.
func readPrivate(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("console: %s is %v, want a regular file 0600", name, fi.Mode())
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("console: %s larger than %d bytes", name, limit)
	}
	return b, err
}

// writeState replaces a state file atomically, 0600. The temporary file is
// always new: one left behind with a looser mode would keep that mode.
func writeState(root *os.Root, name string, b []byte) error {
	tmp := name + ".tmp"
	if err := root.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		_ = root.Remove(tmp) // o original continua íntegro
	}
	return err
}
