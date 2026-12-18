// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

// siemPreview renders fixed examples through the real formatter. It is local
// to the console and must not read destination configuration or send an event.
func (s *Server) siemPreview(w http.ResponseWriter, r *http.Request, _ string) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["sample"]) != 1 {
		fail(w, http.StatusBadRequest, "preview_sample")
		return
	}
	sample := q.Get("sample")
	event, ok := ocsfPreviewEvent(sample)
	if !ok {
		fail(w, http.StatusBadRequest, "preview_sample")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Sample    string          `json:"sample"`
		Synthetic bool            `json:"synthetic"`
		Event     json.RawMessage `json:"event"`
	}{sample, true, json.RawMessage(syslog.OCSF(event))})
}

func ocsfPreviewEvent(sample string) (telemetry.Event, bool) {
	e := telemetry.Event{
		ID: "synthetic-example", Tenant: "example", Host: "gateway.example.invalid",
		TS: time.Unix(0, 0).UTC(), Severity: telemetry.Notice, Outcome: "ok",
	}
	switch sample {
	case "http":
		e.Source, e.Type, e.Component = "gate", "gate.decision", "gate"
		e.Attrs = map[string]any{"decision": "allow", "method": "GET", "status": int64(200), "route": "/example"}
	case "finding":
		e.Source, e.Type, e.Component = "sensor", "sensor.alarm", "sensor"
		e.Severity = telemetry.Warning
		e.Reason = "synthetic_example"
	case "base":
		e.Source, e.Type, e.Component = "telemetry", "siem.destination_changed", "telemetry"
	default:
		return telemetry.Event{}, false
	}
	return e, true
}
