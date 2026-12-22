// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"errors"
	"io"
	"net/http"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Active deception (S-0066, BK-TRAP24, BK-TRAP25): what the edge sends to the jail and how to change it. The screen
// reads apps.env and prepares a new one; like the others, it never writes on the server.

// TrapLogCommand shows, on the server, what the jail answered last. The console has no access to that directory.
const TrapLogCommand = "sudo tail -n 20 /srv/possessio/trap/indicators.jsonl"

// secretFiles is what the edge does with a sensitive file path (.git, .env, dumps): the value of apps.env or, when it
// has none, jail with a decoy name in the jail and off otherwise. The same rule is in deploy/container/apps.sh.
func (e EdgeClient) secretFiles() string {
	if e.SecretFiles != "" {
		return e.SecretFiles
	}
	if e.TrapHost != "" && e.TrapMode != "static" {
		return "jail"
	}
	return "off"
}

func (s *Server) deceptionView(w http.ResponseWriter, _ *http.Request, _ string) {
	edge, err := s.currentEdge()
	out := map[string]any{"configured": !errors.Is(err, errNotConfigured), "log_command": TrapLogCommand}
	if err != nil && !errors.Is(err, errNotConfigured) {
		out["error"] = "unreadable"
	}
	if err == nil {
		out["trap_host"], out["trap_mode"], out["secret_files"], out["secret_files_set"] = edge.TrapHost, edge.TrapMode, edge.secretFiles(), edge.SecretFiles
		out["jail"] = edge.secretFiles() == "jail" || (edge.TrapHost != "" && edge.TrapMode != "static")
	}
	writeJSON(w, http.StatusOK, out)
}

// deceptionPreview returns apps.env with the chosen answer for sensitive files; everything else stays.
func (s *Server) deceptionPreview(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	root, err := jsonstrict.ParseObject(string(body))
	v, ok := root["secret_files"].(string)
	if err != nil || !ok || len(root) != 1 {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	apps, aerr := s.currentApps()
	cur, cerr := s.currentEdge()
	if aerr != nil || cerr != nil {
		fail(w, http.StatusConflict, "apps_file")
		return
	}
	next := cur
	next.SecretFiles = v
	if next.validate() != nil {
		fail(w, http.StatusUnprocessableEntity, "deception: secret_files")
		return
	}
	ch, _ := s.currentChallenge()
	s.audit("deception_prepared", op, "ok", "secret_files="+next.secretFiles())
	writeJSON(w, http.StatusOK, map[string]any{"file": renderApps(apps) + next.lines() + ch.lines(), "command": AppsCommand,
		"unchanged": next.lines() == cur.lines()})
}
