// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A synthetic administrator follows the real handlers from pending setup through
// preview, a locally staged configuration, done, and reopening the assistant.
// Server commands are instructions only: this fixture never executes them. It also checks that preview does not
// change apps.env and that preparing again after done keeps the chosen deceive languages.
func TestSetupConfigurationJourneyWithLanguages(t *testing.T) {
	r, ck := newAppsRig(t)
	session := r.do("GET", "/api/session", nil, ck, nil)
	if session.code != 200 || !strings.Contains(string(session.body), `"setup_pending":true`) {
		t.Fatalf("initial session: %d %s", session.code, session.body)
	}
	if view := r.do("GET", "/api/setup", nil, ck, nil); view.code != 200 {
		t.Fatalf("initial setup: %d", view.code)
	}
	input := setupBody(map[string]any{"provider": "native"}, map[string]any{"provider": "none"})
	input["deceive_langs"] = []any{"es", "pt"}
	original, err := os.ReadFile(filepath.Join(r.dir, "apps.env"))
	if err != nil {
		t.Fatal(err)
	}
	response := r.do("POST", "/api/setup/preview", input, ck, nil)
	var preview setupOut
	if response.code != 200 || json.Unmarshal(response.body, &preview) != nil {
		t.Fatalf("preview %d %s", response.code, response.body)
	}
	after, err := os.ReadFile(filepath.Join(r.dir, "apps.env"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(original) {
		t.Fatal("preview applied configuration")
	}
	var apps, langs string
	for _, step := range preview.Steps {
		if step.ID == "apps" {
			apps = step.File
		}
		if step.ID == "deceive_langs" {
			langs = step.Command
		}
	}
	if apps == "" || langs != DeceiveLangsCommand+"pt,es" {
		t.Fatalf("prepared steps: %+v", preview.Steps)
	}
	if _, err = parseApps(apps); err != nil {
		t.Fatal(err)
	}
	// Represent an operator staging the generated file in this temporary fixture.
	if err = os.WriteFile(filepath.Join(r.dir, "apps.env"), []byte(apps), 0600); err != nil {
		t.Fatal(err)
	}
	if done := r.do("POST", "/api/setup/done", map[string]any{}, ck, nil); done.code != 200 {
		t.Fatalf("done: %d %s", done.code, done.body)
	}
	if session = r.do("GET", "/api/session", nil, ck, nil); !strings.Contains(string(session.body), `"setup_pending":false`) {
		t.Fatal(string(session.body))
	}
	view := r.do("GET", "/api/setup", nil, ck, nil)
	if view.code != 200 || !strings.Contains(string(view.body), `"done":true`) || !strings.Contains(string(view.body), "portal.example.com") {
		t.Fatalf("reopened setup: %d %s", view.code, view.body)
	}
	// Preparing another copy after completion retains the selected language set.
	again := r.do("POST", "/api/setup/preview", input, ck, nil)
	var next setupOut
	if again.code != 200 || json.Unmarshal(again.body, &next) != nil {
		t.Fatalf("second preview: %d %s", again.code, again.body)
	}
	found := false
	for _, step := range next.Steps {
		if step.ID == "deceive_langs" {
			found = step.Command == langs
		}
	}
	if !found {
		t.Fatal("language instructions changed after done")
	}
}
