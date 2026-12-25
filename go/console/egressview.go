// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"possessiosec.com/possessio/go/egress"
)

// Egress guard (BK-CO49): what possessio-egress saw, from the two files it
// writes. Neither has a value of an answer, a canary or a customer id: people
// appear as pseudonyms. The folder with the canaries is not mounted here, and
// every change is a command run on the server (egress.sh).
const (
	egressCommand   = "sudo /opt/possessio/current/deploy/container/egress.sh "
	egressTailBytes = 256 << 10
	egressRecent    = 50
	egressStale     = time.Minute // the service writes the status every 10 s
)

// egressExample is the file the screen shows for a new application; the test runs it through the service's own check.
const egressExample = `{
  "routes": [
    { "id": "account", "prefix": "/account/", "relations": ["cross_account"] },
    { "id": "orders", "prefix": "/api/orders", "relations": ["owner_field"], "owner_fields": ["$.customer_id"] }
  ],
  "session": { "login_path": "/login", "user_field": "username", "cookie": "SESSION", "success_location": "/home" }
}`

var egressAppName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

type egressApp struct {
	egress.AppStatus
	Enforces bool   `json:"enforces"`
	Promote  string `json:"promote,omitempty"`
	Demote   string `json:"demote,omitempty"`
}

func (s *Server) egressView(w http.ResponseWriter, _ *http.Request, op string) {
	out := map[string]any{"configured": s.cfg.EgressDir != "", "admin": s.ops.roleOf(op) == RoleAdmin,
		"turn_on": egressCommand + "on", "apply": egressCommand + "apply APP APP.egress.json",
		"example": egressExample, "canary": egressCommand + "canary CUSTOMER", "owners": egressCommand + "owners APP APP.owners.json"}
	if s.cfg.EgressDir == "" {
		writeJSON(w, http.StatusOK, out)
		return
	}
	st, state := readEgressStatus(s.cfg.EgressDir, s.cfg.Now())
	out["state"], out["at"], out["alarm"] = state, st.At, st.Alarm
	apps := []egressApp{}
	for _, a := range st.Apps {
		if !egressAppName.MatchString(a.App) {
			continue // the name goes into a command the admin copies
		}
		x := egressApp{AppStatus: a, Enforces: a.Canary == egress.ModeEnforce || a.OwnerField == egress.ModeEnforce}
		if a.Canary != egress.ModeEnforce || a.OwnerField != egress.ModeEnforce {
			x.Promote = egressCommand + "promote " + a.App
		}
		if x.Enforces {
			x.Demote = egressCommand + "demote " + a.App
		}
		apps = append(apps, x)
	}
	out["apps"] = apps
	events, err := readEgressEvents(s.cfg.EgressDir)
	out["events"], out["events_unreadable"] = events, err != nil
	writeJSON(w, http.StatusOK, out)
}

// readEgressStatus answers ok, waiting (no file yet), stale or unreadable.
func readEgressStatus(dir string, now time.Time) (st egress.Status, state string) {
	raw, err := readTail(filepath.Join(dir, "status.json"), egressTailBytes)
	if errors.Is(err, os.ErrNotExist) {
		return st, "waiting"
	}
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return egress.Status{}, "unreadable"
	}
	if now.Sub(st.At) > egressStale {
		return st, "stale"
	}
	return st, "ok"
}

// readEgressEvents returns the last findings, newest first.
func readEgressEvents(dir string) ([]egress.Event, error) {
	events := []egress.Event{}
	raw, err := readTail(filepath.Join(dir, "egress.jsonl"), egressTailBytes)
	if errors.Is(err, os.ErrNotExist) {
		return events, nil
	}
	if err != nil {
		return events, err
	}
	for line := range bytes.Lines(raw) {
		var e egress.Event
		if json.Unmarshal(line, &e) == nil && e.Outcome != "" {
			events = append(events, e)
		}
	}
	slices.Reverse(events)
	return events[:min(len(events), egressRecent)], nil
}
