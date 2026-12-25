// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Files of one application in the configuration directory (BK-QC17): <dir>/<app>/<file>.
const (
	FileConfig = "egress.json"
	FileOwners = "owners.json"
	FileModes  = "mode.json"
)

var appName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// SetOptions are what every application of a Set shares.
type SetOptions struct {
	Verifier  func(Context) ContextVerifier // nil: only session bindings give identity
	Clock     func() time.Time
	Log       func(string)
	Event     func(Event)
	HoldLimit int
	State     *State // nil: who is logged in is forgotten when the process stops
}

// Set is the guard of every application of one installation, picked by the host of the request (BK-QC17).
type Set struct {
	dir   string
	o     SetOptions
	mu    sync.RWMutex
	apps  map[string]*setApp
	hosts map[string]*Guard
	alarm string
}

type setApp struct {
	g     *Guard
	host  string
	raw   [3][]byte
	since time.Time
	alarm string
	saved uint64 // generation of the sessions table on disk
}

// AppStatus is what the console shows of one application: no canary, no subject.
type AppStatus struct {
	App        string        `json:"app"`
	Host       string        `json:"host"`
	Canary     Mode          `json:"canary"`
	OwnerField Mode          `json:"owner_field"`
	Routes     []RouteStatus `json:"routes"`
	Canaries   int           `json:"canaries"`
	Session    bool          `json:"session"`
	Since      time.Time     `json:"since"`
	Alarm      string        `json:"alarm,omitempty"`
	Counts     Counts        `json:"counts"`
}

// RouteStatus is one covered route.
type RouteStatus struct {
	ID          string     `json:"id"`
	Prefix      string     `json:"prefix"`
	Relations   []Relation `json:"relations"`
	OwnerFields []string   `json:"owner_fields,omitempty"`
}

// Status is the whole Set.
type Status struct {
	At    time.Time   `json:"at"`
	Apps  []AppStatus `json:"apps"`
	Alarm string      `json:"alarm,omitempty"`
}

// OpenSet reads the directory. An application in enforce that does not load is an error: the edge refuses its traffic
// without this service, and passing it unread would be worse. One in monitor is left out with an alarm.
func OpenSet(dir string, o SetOptions) (*Set, error) {
	if o.Clock == nil {
		o.Clock = time.Now
	}
	if o.Log == nil {
		o.Log = func(string) {}
	}
	s := &Set{dir: filepath.Clean(dir), o: o, apps: map[string]*setApp{}, hosts: map[string]*Guard{}}
	return s, s.Reload()
}

// Reload reads the directory again. What is invalid keeps the version in force and raises an alarm (BK-QC20). The
// error only matters at start: an application in enforce with nothing in force to fall back to.
func (s *Set) Reload() error {
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		s.setAlarm("the configuration directory cannot be read")
		return err
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		s.setAlarm("the configuration directory cannot be read")
		return err
	}
	s.setAlarm("")
	seen := map[string]bool{}
	var bad []error
	for _, e := range entries {
		app := e.Name()
		if !e.IsDir() || !appName.MatchString(app) {
			continue
		}
		seen[app] = true
		if err := s.load(root, app); err != nil {
			bad = append(bad, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for app, m := range s.apps {
		if !seen[app] {
			delete(s.apps, app)
			if m.g != nil {
				delete(s.hosts, m.host)
			}
			s.o.Log("possessio-egress: app=" + app + " removed")
		}
	}
	if s.o.State != nil {
		if err := s.o.State.prune(seen); err != nil {
			s.o.Log("possessio-egress: ALARM state of removed applications not deleted: " + err.Error())
		}
	}
	return errors.Join(bad...)
}

// Save writes the logins of each application that changed since the last time, without the expired ones (BK-QC19).
func (s *Set) Save() error {
	if s.o.State == nil {
		return nil
	}
	s.mu.RLock()
	apps := maps.Clone(s.apps)
	s.mu.RUnlock()
	var bad []error
	for app, m := range apps {
		if m.g == nil || m.g.cfg.Session == nil {
			continue
		}
		gen := m.g.sessions.expire(s.o.Clock())
		if gen == m.saved {
			continue
		}
		if err := s.o.State.save(app, m.g.sessions); err != nil {
			bad = append(bad, fmt.Errorf("app %s: %w", app, err))
			continue
		}
		m.saved = gen
	}
	return errors.Join(bad...)
}

func (s *Set) setAlarm(a string) {
	s.mu.Lock()
	if a != "" && a != s.alarm {
		s.o.Log("possessio-egress: ALARM " + a)
	}
	s.alarm = a
	s.mu.Unlock()
}

func readFiles(root *os.Root, app string) (raw [3][]byte, err error) {
	for i, f := range []string{FileConfig, FileOwners, FileModes} {
		b, err := root.ReadFile(app + "/" + f)
		if errors.Is(err, fs.ErrNotExist) && i > 0 {
			continue
		}
		if err != nil {
			return raw, fmt.Errorf("%s unreadable", f)
		}
		raw[i] = b
	}
	return raw, nil
}

func parseFiles(raw [3][]byte) (*Config, *Owners, Modes, string, error) {
	cfg, err := ParseConfig(raw[0])
	if err != nil {
		return nil, nil, Modes{}, "", err
	}
	if cfg.Context == nil || cfg.Context.Origin == "" {
		return nil, nil, Modes{}, "", errors.New("egress: context.origin missing: it says which host the application answers")
	}
	u, err := url.Parse(cfg.Context.Origin)
	if err != nil || u.Hostname() == "" {
		return nil, nil, Modes{}, "", errors.New("egress: context.origin is not an origin")
	}
	owners := &Owners{}
	if raw[1] != nil {
		if owners, err = ParseOwners(raw[1]); err != nil {
			return nil, nil, Modes{}, "", err
		}
	}
	modes := DefaultModes()
	if raw[2] != nil {
		if modes, err = ParseModes(raw[2]); err != nil {
			return nil, nil, Modes{}, "", err
		}
	}
	return cfg, owners, modes, strings.ToLower(u.Hostname()), nil
}

func (s *Set) load(root *os.Root, app string) error {
	s.mu.RLock()
	old := s.apps[app]
	s.mu.RUnlock()
	raw, err := readFiles(root, app)
	if err == nil && old != nil && old.g != nil && old.alarm == "" && slices.EqualFunc(raw[:], old.raw[:], bytes.Equal) {
		return nil
	}
	var (
		cfg    *Config
		owners *Owners
		modes  Modes
		host   string
	)
	if err == nil {
		cfg, owners, modes, host, err = parseFiles(raw)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && s.hosts[host] != nil && (old == nil || s.hosts[host] != old.g) {
		err = errors.New("egress: another application already answers for this host")
	}
	if err != nil {
		if old == nil {
			old = &setApp{}
			s.apps[app] = old
		}
		if old.alarm != err.Error() {
			old.alarm = err.Error()
			s.o.Log(fmt.Sprintf("possessio-egress: ALARM app=%s refused, keeping what is in force: %v", app, err))
		}
		if old.g == nil && !monitorOnly(raw[2]) {
			return fmt.Errorf("app %s: %w", app, err)
		}
		return nil
	}
	m := &setApp{host: host, raw: raw, since: s.o.Clock().UTC(), saved: math.MaxUint64} // the first save always writes
	if old != nil && old.g != nil && bytes.Equal(old.raw[0], raw[0]) {
		m.g, m.since, m.saved = old.g, old.since, old.saved
		m.g.SwapOwners(owners)
		m.g.SwapModes(modes)
	} else {
		o := Options{Clock: s.o.Clock, Log: func(l string) { s.o.Log(l + " app=" + app) }, HoldLimit: s.o.HoldLimit}
		if s.o.Event != nil {
			o.Event = func(e Event) { e.App = app; s.o.Event(e) }
		}
		if s.o.Verifier != nil {
			o.Context = s.o.Verifier(*cfg.Context)
		}
		if old != nil && old.g != nil {
			o.Key = old.g.key
		} else if s.o.State != nil {
			// The same key in every run: a cookie seen before the restart is found again, and the pseudonyms of the
			// findings stay the same.
			if o.Key, err = s.o.State.derive("mac", app); err != nil {
				return err
			}
		}
		m.g = New(cfg, owners, modes, o)
		if old != nil && old.g != nil { // who is logged in, and who is held, outlives a new version of the routes
			m.g.sessions, m.g.quarantine, m.saved = old.g.sessions, old.g.quarantine, old.saved
			delete(s.hosts, old.host)
		} else if s.o.State != nil && cfg.Session != nil {
			now := s.o.Clock()
			if err := s.o.State.load(app, m.g.sessions, now, now.Add(cfg.Session.lifetime)); err != nil {
				m.g.sessions = newTable(MaxSessions) // nothing from a file that is not whole
				s.o.Log(fmt.Sprintf("possessio-egress: ALARM app=%s logins kept from before not read: %v; users are unverified until they log in again", app, err))
			}
		}
	}
	s.apps[app], s.hosts[host] = m, m.g
	s.o.Log(fmt.Sprintf("possessio-egress: app=%s routes=%d canaries=%d canary=%s owner_field=%s", app, len(cfg.Routes), owners.Len(), modes.Canary, modes.OwnerField))
	return nil
}

// monitorOnly: the mode file says, readably, that nothing blocks.
func monitorOnly(b []byte) bool {
	if b == nil {
		return true
	}
	m, err := ParseModes(b)
	return err == nil && m.observing()
}

// Pick is the guard of the request's host, or nil when no application has one.
func (s *Set) Pick(r Request) *Guard {
	h := strings.ToLower(r.one(":authority"))
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hosts[h]
}

// Status is the state the console reads.
func (s *Set) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := Status{At: s.o.Clock().UTC(), Alarm: s.alarm, Apps: []AppStatus{}}
	for app, m := range s.apps {
		a := AppStatus{App: app, Host: m.host, Since: m.since, Alarm: m.alarm, Routes: []RouteStatus{}}
		if m.g != nil {
			mo := m.g.Modes()
			a.Canary, a.OwnerField, a.Canaries, a.Session, a.Counts = mo.Canary, mo.OwnerField, m.g.owners.Load().Len(), m.g.cfg.Session != nil, m.g.Counts()
			for _, r := range m.g.cfg.Routes {
				a.Routes = append(a.Routes, RouteStatus{ID: r.ID, Prefix: r.Prefix, Relations: r.Relations, OwnerFields: r.OwnerFields})
			}
		}
		st.Apps = append(st.Apps, a)
	}
	slices.SortFunc(st.Apps, func(a, b AppStatus) int { return strings.Compare(a.App, b.App) })
	return st
}

// Prepare checks a configuration the operator wrote and returns it with the context of the application filled in, so
// nobody types the issuer, the audience and the origin the gate signs (BK-QC17).
func Prepare(b []byte, app, issuer, origin string) ([]byte, error) {
	if !appName.MatchString(app) {
		return nil, fmt.Errorf("egress: application name %q", app)
	}
	c, err := ParseConfig(b)
	if err != nil {
		return nil, err
	}
	c.Context = &Context{Issuer: issuer, Audience: app, Origin: origin}
	if err := c.validate(); err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, _, _, _, err := parseFiles([3][]byte{out}); err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
