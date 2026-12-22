// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/websocket"
)

// Config is the bridge's configuration.
type Config struct {
	StateDir         string // history, recordings, signing key (0700)
	Listen           string // local HTTP listener, default 127.0.0.1:0
	Tunnel           Tunnel // public address; default LocalTunnel
	System           System // the account helper
	Now              func() time.Time
	HeartbeatTimeout time.Duration // console silent this long ends the session (default 30 s)
	ApprovalTimeout  time.Duration // a one-time request waits this long (default 5 min)
	MaxConns         int           // simultaneous SSH connections (default 4)
	MinuteUnit       time.Duration // length of a "minute" of duration (default 1 min; shorter only in end-to-end tests)
	SigningKey       ed25519.PrivateKey
	Install          *Install // install.json; when set, a session opens only with a grant (BK-RSUP15)
	Machine          string   // machine digest reported to the console; default MachineID()
	Logf             func(format string, args ...any)
}

// StartRequest is what the console sends when an administrator opens a session.
type StartRequest struct {
	SID       string `json:"sid"`
	PublicKey string `json:"public_key"`
	Reason    string `json:"reason"`
	Minutes   int    `json:"minutes"`
	Level     string `json:"level"`
	Operator  string `json:"operator"`
	// Access code (BK-RSUP15): the ticket, the window to connect and the
	// console's signed grant. Required when the bridge has an installation.
	Ticket      string `json:"ticket,omitempty"`
	CodeMinutes int    `json:"code_minutes,omitempty"`
	Grant       string `json:"grant,omitempty"`
}

// Request asks the administrator for more than the level gives
// (BK-RSUP04, BK-RSUP13): a sudo line refused by the level, or an explicit
// possessio-elevate with a reason. The bridge builds it from what the
// support's command was; nothing the shell prints can create one.
type Request struct {
	ID       int       `json:"id"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`              // "command" (a sudo line) or "elevate"
	Command  string    `json:"command,omitempty"` // what runs as root if approved
	Reason   string    `json:"reason,omitempty"`  // possessio-elevate's reason
	Channel  int       `json:"channel"`
	Status   string    `json:"status"` // pending, then the decision or "expired"
	Operator string    `json:"operator,omitempty"`
	done     chan string
}

// Decisions on a request.
const (
	DecideOnce           = "once"            // run only this command as root
	DecideElevate15      = "elevate_15m"     // sudo for everything for 15 minutes
	DecideElevate30      = "elevate_30m"     // sudo for everything for 30 minutes
	DecideElevateSession = "elevate_session" // sudo for everything until the session ends
	DecideRefuse         = "refuse"
	decideExpired        = "expired"
)

func validDecision(d string) bool {
	switch d {
	case DecideOnce, DecideElevate15, DecideElevate30, DecideElevateSession, DecideRefuse:
		return true
	}
	return false
}

// Elevation is a temporary full sudo on top of the session's level.
type Elevation struct {
	Until    time.Time `json:"until"`
	UntilEnd bool      `json:"until_end"` // until the session ends
	By       string    `json:"by"`
	Request  int       `json:"request"`
	Since    time.Time `json:"since"`
}

// SessionInfo is the status of the open session.
type SessionInfo struct {
	SID               string     `json:"sid"`
	Level             string     `json:"level"`
	Reason            string     `json:"reason"`
	Operator          string     `json:"operator"`
	Started           time.Time  `json:"started"`
	Expires           time.Time  `json:"expires"`
	URL               string     `json:"url"`
	HostKey           string     `json:"host_key"`
	KnownHosts        string     `json:"known_hosts"`
	ClientFingerprint string     `json:"client_fingerprint"`
	Access            string     `json:"access"`
	Connections       int        `json:"connections"`
	BadPaths          int        `json:"bad_paths"`
	BadKeys           int        `json:"bad_keys"`
	Recording         string     `json:"recording"`
	Pending           []Request  `json:"pending"`
	Elevation         *Elevation `json:"elevation,omitempty"`
	Ticket            string     `json:"ticket,omitempty"`
	ConnectBy         time.Time  `json:"connect_by"` // the access code expires if support has not signed in by then
	Connected         bool       `json:"connected"`
}

// HistoryEntry is one finished session (history.jsonl).
type HistoryEntry struct {
	SID               string    `json:"sid"`
	Ticket            string    `json:"ticket,omitempty"`
	Level             string    `json:"level"`
	Reason            string    `json:"reason"`
	Operator          string    `json:"operator"`
	ClientFingerprint string    `json:"client_fingerprint"`
	Started           time.Time `json:"started"`
	Ended             time.Time `json:"ended"`
	EndReason         string    `json:"end_reason"`
	EndedBy           string    `json:"ended_by,omitempty"`
	Recording         string    `json:"recording"`
	SHA256            string    `json:"sha256"`
	Commands          int       `json:"commands"`
	Cleanup           string    `json:"cleanup"` // "ok" or the error
}

// Bridge holds at most one session at a time.
type Bridge struct {
	cfg     Config
	mu      sync.Mutex
	s       *session
	revoked *revocation          // the installation was revoked from the console
	seen    map[string]time.Time // grant nonces already used, until they expire
}

type session struct {
	info     SessionInfo
	secret   string
	client   ssh.PublicKey
	signer   ssh.Signer
	ident    Identity
	rec      *Recorder
	ln       net.Listener
	srv      *http.Server
	conns    map[*ssh.ServerConn]struct{}
	procs    map[*proc]struct{}
	pending  map[int]*Request
	nextReq  int
	nextCh   int
	commands int
	lastBeat time.Time
	timer    *time.Timer
	codeT    *time.Timer // the access code's window; stopped at the first sign-in
	elev     *Elevation  // nil = only the level's rule
	elevT    *time.Timer // ends a timed elevation
	elevGen  int         // grows at every revocation: a command screened before it is killed after it
	cancel   context.CancelFunc
	ending   bool
	ended    chan struct{}
}

// New prepares a bridge. It removes anything a crashed session left (fail
// closed) and creates the signing key of recordings if missing.
func New(cfg Config) (*Bridge, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if cfg.Tunnel == nil {
		cfg.Tunnel = LocalTunnel{}
	}
	if cfg.HeartbeatTimeout == 0 {
		cfg.HeartbeatTimeout = 30 * time.Second
	}
	if cfg.ApprovalTimeout == 0 {
		cfg.ApprovalTimeout = 5 * time.Minute
	}
	if cfg.MinuteUnit <= 0 || cfg.MinuteUnit > time.Minute {
		cfg.MinuteUnit = time.Minute
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 4
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.System == nil {
		return nil, errors.New("no system helper")
	}
	if err := os.MkdirAll(filepath.Join(cfg.StateDir, "recordings"), 0o700); err != nil {
		return nil, err
	}
	if cfg.SigningKey == nil {
		k, err := LoadOrCreateKey(filepath.Join(cfg.StateDir, "recording-signing.key"))
		if err != nil {
			return nil, err
		}
		cfg.SigningKey = k
	}
	if err := cfg.System.Remove(); err != nil {
		return nil, fmt.Errorf("leftover support account could not be removed: %w", err)
	}
	b := &Bridge{cfg: cfg, seen: map[string]time.Time{}}
	if cfg.Install != nil {
		if b.cfg.Machine == "" {
			b.cfg.Machine = MachineID()
		}
		if data, err := readIn(filepath.Join(cfg.StateDir, "install.revoked")); err == nil {
			var r revocation
			if json.Unmarshal(data, &r) == nil && r.IID == cfg.Install.IID {
				b.revoked = &r
			}
		}
		b.loadSeen()
	}
	return b, nil
}

// LoadOrCreateKey reads an Ed25519 seed (32 bytes) or creates one (0600).
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if b, err := readIn(path); err == nil {
		if len(b) != ed25519.SeedSize {
			return nil, errors.New("signing key has the wrong size")
		}
		return ed25519.NewKeyFromSeed(b), nil
	}
	seed := randBytes(ed25519.SeedSize)
	f, err := openIn(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(seed); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	k := ed25519.NewKeyFromSeed(seed)
	pub, _ := ssh.NewPublicKey(k.Public())
	// 0600 like the key: verify runs as the administrator (possessio-history does the same)
	if f, err := openIn(path+".pub", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600); err == nil {
		_, _ = f.Write(ssh.MarshalAuthorizedKey(pub))
		_ = f.Close()
	}
	return k, nil
}

// PublicKey is the key that verifies recordings.
func (b *Bridge) PublicKey() ed25519.PublicKey { return b.cfg.SigningKey.Public().(ed25519.PublicKey) }

// Errors the console shows.
var (
	ErrActive   = errors.New("active")
	ErrNone     = errors.New("none")
	ErrKey      = errors.New("key")
	ErrLevel    = errors.New("level")
	ErrMinutes  = errors.New("minutes")
	ErrReason   = errors.New("reason")
	ErrSID      = errors.New("sid")
	ErrRequest  = errors.New("request")
	ErrMaxTime  = errors.New("max_time")
	ErrRecorder = errors.New("recording")
	ErrDecision = errors.New("decision")
	ErrNotElev  = errors.New("not_elevated")
	ErrGrant    = errors.New("grant")
	ErrRevoked  = errors.New("revoked")
	ErrTicket   = errors.New("ticket")
	ErrCodeMin  = errors.New("code_minutes")
	ErrTunnel   = errors.New("tunnel")
)

func allowedMinutes(m int) bool {
	for _, a := range AllowedMinutes {
		if a == m {
			return true
		}
	}
	return false
}

// Start opens a session: account and sudo rule, host key, recording,
// listener and tunnel. Any failure undoes everything.
func (b *Bridge) Start(req StartRequest) (SessionInfo, error) {
	pk, keySID, err := ParseKey(req.PublicKey)
	if err != nil {
		return SessionInfo{}, ErrKey
	}
	if !ValidLevel(req.Level) {
		return SessionInfo{}, ErrLevel
	}
	if !allowedMinutes(req.Minutes) {
		return SessionInfo{}, ErrMinutes
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || len(req.Reason) > 300 || strings.ContainsAny(req.Reason, "\r\n\x00") {
		return SessionInfo{}, ErrReason
	}
	sid := keySID
	if sid == "" {
		sid = req.SID
	}
	if sid == "" {
		sid = NewSID()
	}
	if !ValidSID(sid) || (req.SID != "" && keySID != "" && req.SID != keySID) {
		return SessionInfo{}, ErrSID
	}
	if req.CodeMinutes == 0 {
		req.CodeMinutes = DefaultCodeMinutes
	}
	if !allowedCode(req.CodeMinutes) {
		return SessionInfo{}, ErrCodeMin
	}
	if req.Ticket != "" && !ValidTicket(req.Ticket) {
		return SessionInfo{}, ErrTicket
	}
	b.mu.Lock()
	if b.s != nil {
		b.mu.Unlock()
		return SessionInfo{}, ErrActive
	}
	if err := b.checkGrant(req, pk, sid); err != nil {
		b.mu.Unlock()
		return SessionInfo{}, err
	}
	s := &session{conns: map[*ssh.ServerConn]struct{}{}, procs: map[*proc]struct{}{}, pending: map[int]*Request{}, ended: make(chan struct{})}
	b.s = s // reserve: a second Start sees ErrActive
	b.mu.Unlock()
	info, err := b.open(s, req, pk, sid)
	if err != nil {
		b.mu.Lock()
		b.s = nil
		b.mu.Unlock()
		return SessionInfo{}, err
	}
	return info, nil
}

func (b *Bridge) open(s *session, req StartRequest, pk ssh.PublicKey, sid string) (SessionInfo, error) {
	now := b.cfg.Now()
	_, hostPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return SessionInfo{}, err
	}
	signer, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		return SessionInfo{}, err
	}
	s.signer, s.client, s.secret = signer, pk, NewSecret()
	name := now.UTC().Format("2006-01-02_15-04-05") + "_" + sid + "_" + hex.EncodeToString(randBytes(3)) + ".cast"
	rec, err := NewRecorder(filepath.Join(b.cfg.StateDir, "recordings", name), "possessio remote support "+sid, b.cfg.Now)
	if err != nil {
		return SessionInfo{}, ErrRecorder
	}
	s.rec = rec
	undo := func() {
		_ = b.cfg.System.Remove()
		if s.ln != nil {
			_ = s.ln.Close()
		}
		b.cfg.Tunnel.Close()
		_ = rec.Mark("session", 0, "start failed")
		_, _ = rec.Close(b.cfg.SigningKey)
	}
	hostFP := Fingerprint(signer.PublicKey())
	if err := rec.Mark("session", 0, fmt.Sprintf("start sid=%s level=%s minutes=%d operator=%s client_key=%s host_key=%s reason=%q",
		sid, req.Level, req.Minutes, req.Operator, Fingerprint(pk), hostFP, req.Reason)); err != nil {
		undo()
		return SessionInfo{}, ErrRecorder
	}
	id, err := b.cfg.System.Create(req.Level)
	if err != nil {
		b.cfg.Logf("support account: %v", err)
		undo()
		return SessionInfo{}, fmt.Errorf("account: %w", err)
	}
	s.ident = id
	ln, err := net.Listen("tcp", b.cfg.Listen)
	if err != nil {
		undo()
		return SessionInfo{}, err
	}
	s.ln = ln
	s.srv = &http.Server{Handler: b.handler(s), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	public, err := b.cfg.Tunnel.Open(ctx, "http://"+ln.Addr().String())
	if err != nil {
		cancel()
		_ = s.srv.Close()
		undo()
		b.cfg.Logf("tunnel: %v", err)
		return SessionInfo{}, fmt.Errorf("%w: %w", ErrTunnel, err)
	}
	u := strings.TrimRight(public, "/") + "/s/" + s.secret
	info := SessionInfo{SID: sid, Ticket: req.Ticket, ConnectBy: now.Add(time.Duration(req.CodeMinutes) * b.cfg.MinuteUnit).UTC(), Level: req.Level, Reason: req.Reason, Operator: req.Operator, Started: now.UTC(),
		Expires: now.Add(time.Duration(req.Minutes) * b.cfg.MinuteUnit).UTC(), URL: u, HostKey: hostFP,
		KnownHosts:        "possessio-" + sid + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
		ClientFingerprint: Fingerprint(pk), Recording: name,
		Access: "possessio-support connect " + u + " --session " + sid + " --host-key " + hostFP}
	b.mu.Lock()
	s.info = info
	s.lastBeat = b.cfg.Now()
	s.timer = time.AfterFunc(time.Duration(req.Minutes)*b.cfg.MinuteUnit, func() { b.end(s, "expired", "") })
	s.codeT = time.AfterFunc(time.Duration(req.CodeMinutes)*b.cfg.MinuteUnit, func() { b.end(s, "code_expired", "") })
	b.mu.Unlock()
	go b.watch(s, ctx)
	_ = rec.Mark("session", 0, "open url_host="+hostOf(public))
	return b.Status().Session.copy(), nil
}

func hostOf(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[:i]
	}
	return u
}

func (si *SessionInfo) copy() SessionInfo {
	if si == nil {
		return SessionInfo{}
	}
	return *si
}

// watch ends the session when the console stops beating or the tunnel dies.
func (b *Bridge) watch(s *session, ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	tunnelDone := b.cfg.Tunnel.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tunnelDone:
			b.end(s, "tunnel_down", "")
			return
		case <-t.C:
			b.mu.Lock()
			silent := b.cfg.Now().Sub(s.lastBeat)
			b.mu.Unlock()
			if silent > b.cfg.HeartbeatTimeout {
				b.end(s, "console_down", "")
				return
			}
		}
	}
}

// Heartbeat is the console saying it is alive; it answers whether a
// session is open and whether it is elevated.
func (b *Bridge) Heartbeat() (active, elevated bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.s == nil || b.s.ending || b.s.rec == nil {
		return false, false
	}
	b.s.lastBeat = b.cfg.Now()
	return true, b.s.elev != nil
}

// Stop ends the session now (the console's button).
func (b *Bridge) Stop(operator string) error {
	b.mu.Lock()
	s := b.s
	b.mu.Unlock()
	if s == nil || s.rec == nil {
		return ErrNone
	}
	b.end(s, "stopped", operator)
	return nil
}

// SetLevel changes the level while the session runs (e.g. up to full).
func (b *Bridge) SetLevel(level, operator string) error {
	if !ValidLevel(level) {
		return ErrLevel
	}
	b.mu.Lock()
	s := b.s
	if s == nil || s.ending || s.rec == nil {
		b.mu.Unlock()
		return ErrNone
	}
	b.mu.Unlock()
	if err := s.rec.Mark("session", 0, "level "+level+" by "+operator); err != nil {
		b.end(s, "recording_failed", "")
		return ErrRecorder
	}
	b.mu.Lock()
	elevated := s.elev != nil
	b.mu.Unlock()
	if !elevated { // while elevated the rule stays full; the new level applies when the elevation ends
		if err := b.cfg.System.SetLevel(level); err != nil {
			return err
		}
	}
	b.mu.Lock()
	s.info.Level = level
	b.mu.Unlock()
	return nil
}

// Extend adds 30 minutes, never beyond 8 hours from the start.
func (b *Bridge) Extend(operator string) (time.Time, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.s
	if s == nil || s.ending || s.rec == nil {
		return time.Time{}, ErrNone
	}
	next := s.info.Expires.Add(ExtendMinutes * b.cfg.MinuteUnit)
	if next.Sub(s.info.Started) > MaxMinutes*b.cfg.MinuteUnit {
		return time.Time{}, ErrMaxTime
	}
	if err := s.rec.Mark("session", 0, "extended to "+next.Format(time.RFC3339)+" by "+operator); err != nil {
		return time.Time{}, ErrRecorder
	}
	s.info.Expires = next
	s.timer.Reset(next.Sub(b.cfg.Now()))
	return next, nil
}

// Decide answers a request: once, a timed or session-long elevation, or refuse.
func (b *Bridge) Decide(id int, decision, operator string) error {
	if !validDecision(decision) {
		return ErrDecision
	}
	b.mu.Lock()
	s := b.s
	if s == nil || s.ending {
		b.mu.Unlock()
		return ErrNone
	}
	r := s.pending[id]
	if r == nil || r.Status != "pending" {
		b.mu.Unlock()
		return ErrRequest
	}
	r.Status, r.Operator = decision, operator
	delete(s.pending, id)
	b.mu.Unlock()
	_ = s.rec.Mark("decision", r.Channel, fmt.Sprintf("#%d %s by %s", id, decision, operator))
	if strings.HasPrefix(decision, "elevate") {
		if err := b.elevate(s, decision, operator, id); err != nil {
			r.done <- DecideRefuse
			return err
		}
	}
	r.done <- decision
	return nil
}

// elevate gives full sudo on top of the level, never past the session's end.
func (b *Bridge) elevate(s *session, decision, operator string, req int) error {
	now := b.cfg.Now()
	b.mu.Lock()
	if s.ending {
		b.mu.Unlock()
		return ErrNone
	}
	e := &Elevation{By: operator, Request: req, Since: now.UTC(), Until: s.info.Expires}
	switch decision {
	case DecideElevate15:
		e.Until = now.Add(15 * b.cfg.MinuteUnit).UTC()
	case DecideElevate30:
		e.Until = now.Add(30 * b.cfg.MinuteUnit).UTC()
	default:
		e.UntilEnd = true
	}
	if !e.UntilEnd && e.Until.After(s.info.Expires) {
		e.Until = s.info.Expires
	}
	if s.elevT != nil {
		s.elevT.Stop()
	}
	s.elev = e
	if !e.UntilEnd {
		s.elevT = time.AfterFunc(e.Until.Sub(now), func() { _ = b.revoke(s, "expired", "") })
	}
	b.mu.Unlock()
	if err := b.cfg.System.SetLevel(LevelFull); err != nil {
		_ = b.revoke(s, "failed", "")
		return err
	}
	until := "session end"
	if !e.UntilEnd {
		until = e.Until.Format(time.RFC3339)
	}
	_ = s.rec.Mark("elevation", 0, fmt.Sprintf("start full sudo until %s by %s (request #%d)", until, operator, req))
	return nil
}

// Revoke ends an elevation now (the console's button).
func (b *Bridge) Revoke(operator string) error {
	b.mu.Lock()
	s := b.s
	b.mu.Unlock()
	if s == nil || s.rec == nil {
		return ErrNone
	}
	return b.revoke(s, "revoked", operator)
}

// revoke puts the level's rule back at once and kills every command still
// running (one may be root through the elevation).
func (b *Bridge) revoke(s *session, reason, by string) error {
	b.mu.Lock()
	if s.elev == nil || s.ending {
		b.mu.Unlock()
		return ErrNotElev
	}
	s.elev = nil
	s.elevGen++
	if s.elevT != nil {
		s.elevT.Stop()
		s.elevT = nil
	}
	level := s.info.Level
	procs := make([]*proc, 0, len(s.procs))
	for p := range s.procs {
		procs = append(procs, p)
	}
	b.mu.Unlock()
	err := b.cfg.System.SetLevel(level)
	for _, p := range procs {
		p.killTree()
	}
	note := fmt.Sprintf("end reason=%s level back to %s, %d running command(s) ended", reason, level, len(procs))
	if by != "" {
		note += " by " + by
	}
	_ = s.rec.Mark("elevation", 0, note)
	if err != nil {
		b.end(s, "revoke_failed", "")
	}
	return err
}

// effective is the level sudo has now (full while elevated) and the
// revocation generation it was read at.
func (b *Bridge) effective(s *session) (string, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.elev != nil {
		return LevelFull, s.elevGen
	}
	return s.info.Level, s.elevGen
}

// Status is what the console shows.
type Status struct {
	Active    bool           `json:"active"`
	Session   *SessionInfo   `json:"session,omitempty"`
	Install   *InstallStatus `json:"install,omitempty"`
	History   []HistoryEntry `json:"history"`
	PublicKey string         `json:"recording_key"`
}

func (b *Bridge) Status() Status {
	pub, _ := ssh.NewPublicKey(b.PublicKey())
	st := Status{History: b.History(20), PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))}
	b.mu.Lock()
	defer b.mu.Unlock()
	if in := b.cfg.Install; in != nil {
		is := &InstallStatus{IID: in.IID, TokenHash: TokenHash(in.Token), Machine: b.cfg.Machine}
		if r := b.revoked; r != nil {
			at := r.At
			is.Revoked, is.RevokedAt, is.RevokedBy = true, &at, r.By
		}
		st.Install = is
	}
	if s := b.s; s != nil && s.rec != nil && s.info.SID != "" && !s.ending {
		info := s.info
		info.Connections = len(s.conns)
		info.Pending = []Request{}
		for _, r := range s.pending {
			info.Pending = append(info.Pending, *r)
		}
		if s.elev != nil {
			e := *s.elev
			info.Elevation = &e
		}
		st.Active, st.Session = true, &info
	}
	return st
}

// Events returns live events after seq and a channel closed at the next one.
func (b *Bridge) Events(seq int64) ([]Event, <-chan struct{}) {
	b.mu.Lock()
	s := b.s
	b.mu.Unlock()
	if s == nil || s.rec == nil {
		return nil, nil
	}
	return s.rec.Since(seq)
}

// end closes everything; safe to call more than once and from any goroutine.
// Order matters: connections go first (support loses access at once), then
// the account and its rule, then the tunnel, then the recording is signed.
func (b *Bridge) end(s *session, reason, by string) {
	b.mu.Lock()
	if s.ending || b.s != s {
		b.mu.Unlock()
		return
	}
	s.ending = true
	if s.timer != nil {
		s.timer.Stop()
	}
	if s.codeT != nil {
		s.codeT.Stop()
	}
	if s.elevT != nil { // the elevation ends with the account below
		s.elevT.Stop()
	}
	s.elev = nil
	conns := make([]*ssh.ServerConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	procs := make([]*proc, 0, len(s.procs))
	for p := range s.procs {
		procs = append(procs, p)
	}
	pend := make([]*Request, 0, len(s.pending))
	for _, r := range s.pending {
		r.Status = "expired"
		pend = append(pend, r)
	}
	s.pending = map[int]*Request{}
	b.mu.Unlock()

	if s.srv != nil {
		_ = s.srv.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	for _, p := range procs {
		p.killTree()
	}
	for _, r := range pend {
		select {
		case r.done <- decideExpired:
		default:
		}
	}
	cleanup := "ok"
	if err := b.cfg.System.Remove(); err != nil {
		cleanup = err.Error()
		b.cfg.Logf("support account removal: %v", err)
	}
	b.cfg.Tunnel.Close()
	if s.cancel != nil {
		s.cancel()
	}
	note := "end reason=" + reason
	if by != "" {
		note += " by=" + by
	}
	_ = s.rec.Mark("session", 0, note+" cleanup="+cleanup)
	sum, err := s.rec.Close(b.cfg.SigningKey)
	if err != nil {
		b.cfg.Logf("recording signature: %v", err)
	}
	b.mu.Lock()
	h := HistoryEntry{SID: s.info.SID, Ticket: s.info.Ticket, Level: s.info.Level, Reason: s.info.Reason, Operator: s.info.Operator, ClientFingerprint: s.info.ClientFingerprint,
		Started: s.info.Started, Ended: b.cfg.Now().UTC(), EndReason: reason, EndedBy: by, Recording: s.info.Recording, SHA256: sum,
		Commands: s.commands, Cleanup: cleanup}
	s.client = nil
	b.s = nil
	b.mu.Unlock()
	b.appendHistory(h)
	close(s.ended)
}

func (b *Bridge) appendHistory(h HistoryEntry) {
	line, _ := json.Marshal(h)

	f, err := os.OpenFile(filepath.Join(b.cfg.StateDir, "history.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		b.cfg.Logf("history: %v", err)
		return
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Close()
}

// History returns the newest n finished sessions, newest first.
func (b *Bridge) History(n int) []HistoryEntry {
	data, err := os.ReadFile(filepath.Join(b.cfg.StateDir, "history.jsonl"))
	out := []HistoryEntry{}
	if err != nil {
		return out
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		var h HistoryEntry
		if json.Unmarshal([]byte(lines[i]), &h) == nil {
			out = append(out, h)
		}
	}
	return out
}

// Wait blocks until the open session (if any) has ended; for tests.
func (b *Bridge) waitEnded() {
	b.mu.Lock()
	s := b.s
	b.mu.Unlock()
	if s != nil {
		<-s.ended
	}
}

// handler serves only the secret path, as a WebSocket carrying SSH (BK-RSUP05).
func (b *Bridge) handler(s *session) http.Handler {
	ws := websocket.Server{
		Handshake: func(*websocket.Config, *http.Request) error { return nil }, // not a browser endpoint: no Origin to check
		Handler: func(c *websocket.Conn) {
			c.PayloadType = websocket.BinaryFrame
			b.serveSSH(s, c)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok, ok := strings.CutPrefix(r.URL.Path, "/s/")
		if !ok || subtle.ConstantTimeCompare([]byte(tok), []byte(s.secret)) != 1 {
			b.mu.Lock()
			s.info.BadPaths++
			n := s.info.BadPaths
			b.mu.Unlock()
			if n <= 20 || n%100 == 0 {
				_ = s.rec.Mark("refused", 0, fmt.Sprintf("wrong path (%d so far)", n))
			}
			http.NotFound(w, r)
			return
		}
		ws.ServeHTTP(w, r)
	})
}
