// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

// ControlHandler is the bridge's local API, served on a Unix socket that only
// the console's account can open (BK-RSUP11). The console authenticates the
// administrator and writes its own trail; the bridge records the session.
func (b *Bridge) ControlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusOK, b.Status()) })
	mux.HandleFunc("POST /v1/start", func(w http.ResponseWriter, r *http.Request) {
		var in StartRequest
		if !decode(r, &in) {
			replyErr(w, http.StatusBadRequest, "body")
			return
		}
		info, err := b.Start(in)
		if err != nil {
			replyErr(w, codeOf(err), errName(err))
			return
		}
		reply(w, http.StatusOK, info)
	})
	mux.HandleFunc("POST /v1/stop", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Operator string `json:"operator"`
		}
		if !decode(r, &in) {
			replyErr(w, http.StatusBadRequest, "body")
			return
		}
		if err := b.Stop(in.Operator); err != nil {
			replyErr(w, codeOf(err), errName(err))
			return
		}
		reply(w, http.StatusOK, map[string]bool{"stopped": true})
	})
	mux.HandleFunc("POST /v1/level", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Level    string `json:"level"`
			Operator string `json:"operator"`
		}
		if !decode(r, &in) {
			replyErr(w, http.StatusBadRequest, "body")
			return
		}
		if err := b.SetLevel(in.Level, in.Operator); err != nil {
			replyErr(w, codeOf(err), errName(err))
			return
		}
		reply(w, http.StatusOK, map[string]string{"level": in.Level})
	})
	mux.HandleFunc("POST /v1/extend", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Operator string `json:"operator"`
		}
		if !decode(r, &in) {
			replyErr(w, http.StatusBadRequest, "body")
			return
		}
		t, err := b.Extend(in.Operator)
		if err != nil {
			replyErr(w, codeOf(err), errName(err))
			return
		}
		reply(w, http.StatusOK, map[string]time.Time{"expires": t})
	})
	mux.HandleFunc("POST /v1/decide", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID       int    `json:"id"`
			Decision string `json:"decision"`
			Operator string `json:"operator"`
		}
		if !decode(r, &in) {
			replyErr(w, http.StatusBadRequest, "body")
			return
		}
		if err := b.Decide(in.ID, in.Decision, in.Operator); err != nil {
			replyErr(w, codeOf(err), errName(err))
			return
		}
		reply(w, http.StatusOK, map[string]string{"decision": in.Decision})
	})
	mux.HandleFunc("POST /v1/revoke", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Operator string `json:"operator"`
		}
		if !decode(r, &in) {
			replyErr(w, http.StatusBadRequest, "body")
			return
		}
		if err := b.Revoke(in.Operator); err != nil {
			replyErr(w, codeOf(err), errName(err))
			return
		}
		reply(w, http.StatusOK, map[string]bool{"revoked": true})
	})
	mux.HandleFunc("POST /v1/install/revoke", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Operator string `json:"operator"`
		}
		if !decode(r, &in) {
			replyErr(w, http.StatusBadRequest, "body")
			return
		}
		if err := b.RevokeInstall(in.Operator); err != nil {
			replyErr(w, codeOf(err), errName(err))
			return
		}
		reply(w, http.StatusOK, map[string]bool{"revoked": true})
	})
	mux.HandleFunc("POST /v1/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		active, elevated := b.Heartbeat()
		reply(w, http.StatusOK, map[string]bool{"active": active, "elevated": elevated})
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		evs, next := b.Events(since)
		if len(evs) == 0 && next != nil && r.URL.Query().Get("wait") == "1" {
			select {
			case <-next:
				evs, _ = b.Events(since)
			case <-time.After(20 * time.Second):
			case <-r.Context().Done():
			}
		}
		if evs == nil {
			evs = []Event{}
		}
		reply(w, http.StatusOK, map[string]any{"events": evs})
	})
	return mux
}

func decode(r *http.Request, v any) bool {
	d := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func replyErr(w http.ResponseWriter, code int, name string) {
	reply(w, code, map[string]string{"error": name})
}

func codeOf(err error) int {
	switch {
	case errors.Is(err, ErrActive):
		return http.StatusConflict
	case errors.Is(err, ErrNone), errors.Is(err, ErrRequest), errors.Is(err, ErrNotElev):
		return http.StatusNotFound
	case errors.Is(err, ErrKey), errors.Is(err, ErrLevel), errors.Is(err, ErrMinutes), errors.Is(err, ErrReason),
		errors.Is(err, ErrSID), errors.Is(err, ErrMaxTime), errors.Is(err, ErrDecision), errors.Is(err, ErrTicket), errors.Is(err, ErrCodeMin):
		return http.StatusBadRequest
	case errors.Is(err, ErrGrant), errors.Is(err, ErrRevoked):
		return http.StatusForbidden
	}
	return http.StatusBadGateway
}

func errName(err error) string {
	for _, e := range []error{ErrActive, ErrNone, ErrKey, ErrLevel, ErrMinutes, ErrReason, ErrSID, ErrRequest, ErrMaxTime, ErrRecorder, ErrDecision, ErrNotElev, ErrGrant, ErrRevoked, ErrTicket, ErrCodeMin, ErrTunnel} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "bridge_failed"
}
