// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"possessiosec.com/possessio/go/rsupport"
)

// Remote support (S-0069): the console is the only place an administrator
// opens, watches and ends a session; possessio-support-bridge (root, on the
// server) does the rest behind a Unix socket. The console writes every step
// in its trail and keeps the bridge alive with a heartbeat: when the console
// goes away, the bridge ends the session by itself (BK-RSUP12).

const rsHeartbeat = 5 * time.Second

type remoteSupport struct {
	client   *http.Client
	mu       sync.Mutex
	active   bool
	elevated bool
	lastSeen string // newest finished session already written in the trail
}

func newRemoteSupport(socket string) *remoteSupport {
	if socket == "" {
		return nil
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second}
	return &remoteSupport{client: &http.Client{Transport: tr, Timeout: 30 * time.Second}}
}

// bridgeURL devolve o endereço de um ponto conhecido da ponte, montado só com literais: a console nunca chama na
// ponte um caminho que veio de fora dela.
func bridgeURL(path string) (string, bool) {
	switch path {
	case "/v1/decide":
		return "http://bridge/v1/decide", true
	case "/v1/events":
		return "http://bridge/v1/events", true
	case "/v1/extend":
		return "http://bridge/v1/extend", true
	case "/v1/heartbeat":
		return "http://bridge/v1/heartbeat", true
	case "/v1/install/revoke":
		return "http://bridge/v1/install/revoke", true
	case "/v1/level":
		return "http://bridge/v1/level", true
	case "/v1/revoke":
		return "http://bridge/v1/revoke", true
	case "/v1/start":
		return "http://bridge/v1/start", true
	case "/v1/status":
		return "http://bridge/v1/status", true
	case "/v1/stop":
		return "http://bridge/v1/stop", true
	}
	return "", false
}

// call sends one request to the bridge; out may be nil. path is one of bridgeURL's; query goes apart.
func (rs *remoteSupport) call(method, path string, query url.Values, in, out any) (int, error) {
	u, ok := bridgeURL(path)
	if !ok {
		return 0, fmt.Errorf("remote support: unknown bridge path %q", path)
	}
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := rs.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, err
	}
	if out != nil {
		_ = json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// heartbeatLoop keeps the bridge's session alive while the console runs and
// writes in the trail the sessions that ended without a click here (time,
// tunnel, recording failure).
func (s *Server) heartbeatLoop() {
	t := time.NewTicker(rsHeartbeat)
	defer t.Stop()
	for range t.C {
		s.rsBeat()
	}
}

func (s *Server) rsBeat() {
	rs := s.rs
	var hb struct {
		Active   bool `json:"active"`
		Elevated bool `json:"elevated"`
	}
	if _, err := rs.call(http.MethodPost, "/v1/heartbeat", nil, map[string]any{}, &hb); err != nil {
		return
	}
	rs.mu.Lock()
	was, wasElev := rs.active, rs.elevated
	rs.active, rs.elevated = hb.Active, hb.Elevated
	rs.mu.Unlock()
	if wasElev && !hb.Elevated && hb.Active { // expired by time; a click here writes its own line
		s.audit("remote_support.elevation_ended", "", "ok", "reason=expired")
	}
	if was && !hb.Active {
		s.rsAuditEnded()
	}
}

// rsAuditEnded writes the newest finished session once.
func (s *Server) rsAuditEnded() {
	var st rsupport.Status
	if _, err := s.rs.call(http.MethodGet, "/v1/status", nil, nil, &st); err != nil || len(st.History) == 0 {
		return
	}
	h := st.History[0]
	key := h.SID + "@" + h.Ended.Format(time.RFC3339Nano)
	s.rs.mu.Lock()
	seen := s.rs.lastSeen == key
	s.rs.lastSeen = key
	s.rs.mu.Unlock()
	if seen {
		return
	}
	s.audit("remote_support.ended", h.EndedBy, "ok", fmt.Sprintf("ticket=%s sid=%s reason=%s level=%s commands=%d recording=%s sha256=%s cleanup=%s",
		h.Ticket, h.SID, h.EndReason, h.Level, h.Commands, h.Recording, h.SHA256, h.Cleanup))
}

// remoteSupportView: status for everyone signed in; only an admin acts.
func (s *Server) remoteSupportView(w http.ResponseWriter, r *http.Request, op string) {
	out := map[string]any{"configured": s.rs != nil, "admin": s.ops.roleOf(op) == RoleAdmin,
		"minutes": rsupport.AllowedMinutes, "max_minutes": rsupport.MaxMinutes, "extend_minutes": rsupport.ExtendMinutes,
		"levels": []string{rsupport.LevelFull, rsupport.LevelAdjust, rsupport.LevelRead}, "default_level": rsupport.LevelFull}
	s.rsInstallsView(out, r)
	if s.rs == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	var st rsupport.Status
	if _, err := s.rs.call(http.MethodGet, "/v1/status", nil, nil, &st); err != nil {
		out["bridge"] = "down"
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["bridge"] = "up"
	out["status"] = st
	writeJSON(w, http.StatusOK, out)
}

// rsAdmin checks method, configuration and role; it writes the refusal.
func (s *Server) rsAdmin(w http.ResponseWriter, r *http.Request, op, event string) bool {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return false
	}
	if s.rs == nil {
		fail(w, http.StatusServiceUnavailable, "not_configured")
		return false
	}
	if s.ops.roleOf(op) != RoleAdmin {
		s.audit(event, op, "refused", "not_admin")
		fail(w, http.StatusForbidden, "not_admin")
		return false
	}
	return true
}

func (s *Server) rsForward(w http.ResponseWriter, op, event, path string, in any, detail string) {
	var out map[string]any
	code, err := s.rs.call(http.MethodPost, path, nil, in, &out)
	if err != nil {
		s.audit(event, op, "error", "bridge_down")
		fail(w, http.StatusBadGateway, "bridge_down")
		return
	}
	if code != http.StatusOK {
		reason, _ := out["error"].(string)
		if reason == "" {
			reason = "bridge_failed"
		}
		s.audit(event, op, "refused", reason)
		fail(w, code, reason)
		return
	}
	if sid, ok := out["sid"].(string); ok {
		detail = "sid=" + sid + " host_key=" + fmt.Sprint(out["host_key"]) + " " + detail
	}
	s.audit(event, op, "ok", detail)
	writeJSON(w, http.StatusOK, out)
}

// remoteSupportStart opens a session (BK-RSUP01..RSUP04): the pasted key,
// a reason, a duration among the allowed ones, a level and the
// acknowledgement that log excerpts may go through an AI.
func (s *Server) remoteSupportStart(w http.ResponseWriter, r *http.Request, op string) {
	if !s.rsAdmin(w, r, op, "remote_support.start") || !s.rsMFA(w, r, op, "remote_support.start") {
		return
	}
	var in struct {
		PublicKey   string `json:"public_key"`
		Reason      string `json:"reason"`
		Minutes     int    `json:"minutes"`
		Level       string `json:"level"`
		AIAck       bool   `json:"ai_ack"`
		Ticket      string `json:"ticket"`
		CodeMinutes int    `json:"code_minutes"`
	}
	if !decodeStrict(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if !in.AIAck {
		s.audit("remote_support.start", op, "refused", "ai_ack")
		fail(w, http.StatusBadRequest, "ai_ack")
		return
	}
	pk, sid, err := rsupport.ParseKey(in.PublicKey)
	if err != nil {
		s.audit("remote_support.start", op, "refused", "key")
		fail(w, http.StatusBadRequest, "key")
		return
	}
	if in.Level == "" {
		in.Level = rsupport.LevelFull
	}
	if sid == "" {
		sid = rsupport.NewSID()
	}
	if !rsupport.ValidTicket(in.Ticket) {
		s.audit("remote_support.start", op, "refused", "ticket")
		fail(w, http.StatusBadRequest, "ticket")
		return
	}
	if in.CodeMinutes == 0 {
		in.CodeMinutes = rsupport.DefaultCodeMinutes
	}
	req := rsupport.StartRequest{SID: sid, PublicKey: in.PublicKey, Reason: in.Reason, Minutes: in.Minutes, Level: in.Level, Operator: op,
		Ticket: in.Ticket, CodeMinutes: in.CodeMinutes}
	iid := ""
	if s.rsi != nil { // the access code: signed for the installation the bridge holds (BK-RSUP15)
		var bst rsupport.Status
		if _, err := s.rs.call(http.MethodGet, "/v1/status", nil, nil, &bst); err != nil {
			s.audit("remote_support.start", op, "error", "bridge_down")
			fail(w, http.StatusBadGateway, "bridge_down")
			return
		}
		reason, got := s.rsGrant(&req, bst)
		if reason != "" {
			s.audit("remote_support.start", op, "refused", reason+" ticket="+in.Ticket)
			fail(w, http.StatusForbidden, reason)
			return
		}
		iid = got
	}
	s.rs.mu.Lock()
	s.rs.active = true
	s.rs.mu.Unlock()
	s.rsForward(w, op, "remote_support.start", "/v1/start", req,
		fmt.Sprintf("ticket=%s iid=%s code_minutes=%d level=%s minutes=%d client_key=%s reason=%q", in.Ticket, iid, in.CodeMinutes, in.Level, in.Minutes, rsupport.Fingerprint(pk), in.Reason))
}

func (s *Server) remoteSupportStop(w http.ResponseWriter, r *http.Request, op string) {
	if !s.rsAdmin(w, r, op, "remote_support.stop") {
		return
	}
	var in struct{}
	if !decodeStrict(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	s.rsForward(w, op, "remote_support.stop", "/v1/stop", map[string]string{"operator": op}, "")
	s.rsAuditEnded()
	s.rs.mu.Lock()
	s.rs.active = false
	s.rs.mu.Unlock()
}

func (s *Server) remoteSupportLevel(w http.ResponseWriter, r *http.Request, op string) {
	if !s.rsAdmin(w, r, op, "remote_support.level") {
		return
	}
	var in struct {
		Level string `json:"level"`
	}
	if !decodeStrict(r, &in) || !rsupport.ValidLevel(in.Level) {
		fail(w, http.StatusBadRequest, "level")
		return
	}
	s.rsForward(w, op, "remote_support.level", "/v1/level", map[string]string{"level": in.Level, "operator": op}, "level="+in.Level)
}

func (s *Server) remoteSupportExtend(w http.ResponseWriter, r *http.Request, op string) {
	if !s.rsAdmin(w, r, op, "remote_support.extend") {
		return
	}
	var in struct{}
	if !decodeStrict(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	s.rsForward(w, op, "remote_support.extend", "/v1/extend", map[string]string{"operator": op}, "+"+strconv.Itoa(rsupport.ExtendMinutes)+"min")
}

func (s *Server) remoteSupportDecide(w http.ResponseWriter, r *http.Request, op string) {
	if !s.rsAdmin(w, r, op, "remote_support.decide") {
		return
	}
	var in struct {
		ID       int    `json:"id"`
		Decision string `json:"decision"`
	}
	if !decodeStrict(r, &in) || in.ID <= 0 {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	switch in.Decision {
	case rsupport.DecideOnce, rsupport.DecideElevate15, rsupport.DecideElevate30, rsupport.DecideElevateSession, rsupport.DecideRefuse:
	default:
		fail(w, http.StatusBadRequest, "decision")
		return
	}
	s.rsForward(w, op, "remote_support.decide", "/v1/decide", map[string]any{"id": in.ID, "decision": in.Decision, "operator": op},
		fmt.Sprintf("request=%d decision=%s", in.ID, in.Decision))
	if in.Decision != rsupport.DecideOnce && in.Decision != rsupport.DecideRefuse {
		s.rs.mu.Lock()
		s.rs.elevated = true
		s.rs.mu.Unlock()
	}
}

// remoteSupportRevoke ends a temporary elevation now (BK-RSUP13).
func (s *Server) remoteSupportRevoke(w http.ResponseWriter, r *http.Request, op string) {
	if !s.rsAdmin(w, r, op, "remote_support.revoke") {
		return
	}
	var in struct{}
	if !decodeStrict(r, &in) {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	s.rs.mu.Lock()
	s.rs.elevated = false
	s.rs.mu.Unlock()
	s.rsForward(w, op, "remote_support.revoke", "/v1/revoke", map[string]string{"operator": op}, "")
}

// remoteSupportEvents is the live tab's feed: every signed-in operator may watch.
func (s *Server) remoteSupportEvents(w http.ResponseWriter, r *http.Request, _ string) {
	if s.rs == nil {
		fail(w, http.StatusServiceUnavailable, "not_configured")
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	var out map[string]any
	if _, err := s.rs.call(http.MethodGet, "/v1/events", url.Values{"since": {strconv.FormatInt(since, 10)}}, nil, &out); err != nil {
		fail(w, http.StatusBadGateway, "bridge_down")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}
