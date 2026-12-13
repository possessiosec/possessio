// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/telemetry/panel"
)

// Telemetry is the possessio-telemetry panel API the SIEM screen drives
// (telemetry.md §8). The console calls it with its own client certificate
// and names the signed-in operator in Possessio-Actor (BK-T79); the
// telemetry keeps every rule of its own: strict JSON, secrets by reference,
// If-Match, change announced to the old destinations before it applies.
type Telemetry struct {
	BaseURL string // e.g. https://telemetry:9300
	Client  *http.Client
}

var destIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

const maxSIEMAnswer = 1 << 20

func (t *Telemetry) call(method, path, operator string, version int64, body []byte) (int, []byte, error) {
	base, err := url.Parse(t.BaseURL)
	if err != nil {
		return 0, nil, err
	}
	u := strings.TrimSuffix(base.String(), "/") + path // path is built from constants and an escaped, validated id
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set(panel.DelegatedActorHeader, operator)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if version > 0 {
		req.Header.Set("If-Match", `"`+strconv.FormatInt(version, 10)+`"`)
	}
	c := t.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxSIEMAnswer))
	return res.StatusCode, b, err
}

func (s *Server) siemList(w http.ResponseWriter, r *http.Request, op string) {
	if s.cfg.Telemetry == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"configured": false})
		return
	}
	code, b, err := s.cfg.Telemetry.call(http.MethodGet, "/v1/siem/destinations", op, 0, nil)
	if err != nil || !json.Valid(b) {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"configured": true, "error": "telemetry_unreachable"})
		return
	}
	writeJSON(w, code, map[string]interface{}{"configured": true, "answer": json.RawMessage(b)})
}

// siemChange is every change from the SIEM screen: one POST, so the console
// keeps its rule of GET and POST only and the CSRF check on every POST.
func (s *Server) siemChange(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if s.cfg.Telemetry == nil {
		fail(w, http.StatusConflict, "not_configured")
		return
	}
	var in struct {
		Op          string          `json:"op"`
		ID          string          `json:"id"`
		Version     int64           `json:"version"`
		Destination json.RawMessage `json:"destination"`
	}
	if !decode(r, &in) || (in.Op != "create" && !destIDRe.MatchString(in.ID)) || in.Version < 0 {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	var method, path string
	var body []byte
	base := "/v1/siem/destinations"
	switch in.Op {
	case "create", "replace":
		var obj map[string]json.RawMessage
		if json.Unmarshal(in.Destination, &obj) != nil {
			fail(w, http.StatusBadRequest, "destination")
			return
		}
		body = in.Destination
		method, path = http.MethodPost, base
		if in.Op == "replace" {
			method, path = http.MethodPut, base+"/"+url.PathEscape(in.ID)
		}
	case "delete":
		method, path = http.MethodDelete, base+"/"+url.PathEscape(in.ID)
	case "pause", "resume", "validate", "test":
		method, path = http.MethodPost, base+"/"+url.PathEscape(in.ID)+"/"+in.Op
	default:
		fail(w, http.StatusBadRequest, "op")
		return
	}
	code, b, err := s.cfg.Telemetry.call(method, path, op, in.Version, body)
	id := in.ID
	if id == "" {
		var d struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(in.Destination, &d) // só para a trilha; a telemetria valida o corpo
		if destIDRe.MatchString(d.ID) {
			id = d.ID
		}
	}
	if err != nil {
		s.audit("siem_"+in.Op, op, "failed", id+": telemetry_unreachable")
		fail(w, http.StatusBadGateway, "telemetry_unreachable")
		return
	}
	result := "ok"
	if code >= 300 {
		result = "refused"
	}
	s.audit("siem_"+in.Op, op, result, id+": "+strconv.Itoa(code))
	if len(b) == 0 {
		b = []byte("{}")
	}
	if !json.Valid(b) {
		fail(w, http.StatusBadGateway, "telemetry_answer")
		return
	}
	writeJSON(w, code, json.RawMessage(b))
}
