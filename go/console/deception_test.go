// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BK-TRAP25, ST-1186: every screen that writes apps.env again keeps the answer for sensitive files, whatever it is,
// and never writes one that was not there (no line means automatic: jail with a decoy name in the jail). Before, any
// of them dropped the line and the next apps.sh apply sent .env and .git to the application.
func TestScreensKeepSecretFiles(t *testing.T) {
	list := []map[string]any{{"name": "dvwa", "host": "dvwa.example.com", "scheme": "http", "internal": "10.0.0.10", "port": 80, "prefix": "/"}}
	trap := banBody()
	trap["trap"], trap["trap_host"], trap["trap_target"] = true, "staging.example.com", "203.0.113.10"
	screens := map[string]map[string]any{
		"/api/apps/preview":  {"apps": list},
		"/api/front/preview": {"provider": "cloudflare"},
		"/api/ban/preview":   trap,
		"/api/setup/preview": setupBody(map[string]any{"provider": "native", "when": "under-attack"}, map[string]any{"provider": "cloudflare"}),
	}
	for _, v := range []string{"", "off", "jail", "notfound"} {
		r, ck, dir := newBanRig(t, "")
		line := "POSSESSIO_EDGE_SECRET_FILES=" + v
		file := appsEnv
		if v != "" {
			file += line + "\n"
		}
		if err := os.WriteFile(filepath.Join(dir, "apps.env"), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		for path, body := range screens {
			p := r.do("POST", path, body, ck, nil)
			f := appsFileOf(t, p.body)
			got := strings.Count(f, "POSSESSIO_EDGE_SECRET_FILES=")
			if p.code != 200 || f == "" || (v == "" && got != 0) || (v != "" && (got != 1 || !strings.Contains(f, line+"\n"))) {
				t.Errorf("%q: %s changed it: %d %s", v, path, p.code, f)
			}
		}
		// the deception screen writes exactly what was chosen; "" goes back to automatic
		for _, w := range []string{"", "off", "jail", "notfound"} {
			p := r.do("POST", "/api/deception/preview", map[string]any{"secret_files": w}, ck, nil)
			var out struct {
				File      string `json:"file"`
				Unchanged bool   `json:"unchanged"`
			}
			ok := p.code == 200 && json.Unmarshal(p.body, &out) == nil && out.Unchanged == (w == v)
			if w == "" {
				ok = ok && !strings.Contains(out.File, "POSSESSIO_EDGE_SECRET_FILES")
			} else {
				ok = ok && strings.Count(out.File, "POSSESSIO_EDGE_SECRET_FILES=") == 1 && strings.Contains(out.File, "POSSESSIO_EDGE_SECRET_FILES="+w+"\n")
			}
			if !ok {
				t.Errorf("%q -> %q: %d %s", v, w, p.code, p.body)
			}
		}
	}
}

// appsFileOf is the apps.env a screen prepared: "file", "apps_file" or the assistant's apps.env step.
func appsFileOf(t *testing.T, body []byte) string {
	t.Helper()
	var out struct {
		File     string      `json:"file"`
		AppsFile string      `json:"apps_file"`
		Steps    []setupStep `json:"steps"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	for _, st := range out.Steps {
		if st.Name == "apps.env" {
			return st.File
		}
	}
	if out.AppsFile != "" {
		return out.AppsFile
	}
	return out.File
}

// BK-TRAP24, ST-1187, ST-1188: the screen says what goes to the jail now and prepares the change.
func TestDeceptionScreen(t *testing.T) {
	r, ck, dir := newBanRig(t, "")
	for _, c := range []struct {
		lines, files string
		jail         bool
	}{
		{"", "off", false},
		{"POSSESSIO_EDGE_TRAP_HOST=staging.example.com\n", "jail", true},
		{"POSSESSIO_EDGE_TRAP_HOST=staging.example.com\nPOSSESSIO_EDGE_TRAP_MODE=static\n", "off", false},
		{"POSSESSIO_EDGE_TRAP_HOST=staging.example.com\nPOSSESSIO_EDGE_SECRET_FILES=off\n", "off", true},
		{"POSSESSIO_EDGE_SECRET_FILES=jail\n", "jail", true},
	} {
		_ = os.WriteFile(filepath.Join(dir, "apps.env"), []byte(appsEnv+c.lines), 0o600)
		var v struct {
			Files string `json:"secret_files"`
			Jail  bool   `json:"jail"`
		}
		if p := r.do("GET", "/api/deception", nil, ck, nil); p.code != 200 || json.Unmarshal(p.body, &v) != nil || v.Files != c.files || v.Jail != c.jail {
			t.Errorf("%q: %+v, want %s %v", c.lines, v, c.files, c.jail)
		}
	}
	p := r.do("POST", "/api/deception/preview", map[string]any{"secret_files": "off"}, ck, nil)
	var out struct{ File, Command string }
	if p.code != 200 || json.Unmarshal(p.body, &out) != nil || !strings.Contains(out.File, "POSSESSIO_EDGE_SECRET_FILES=off\n") || out.Command != AppsCommand {
		t.Fatalf("%d %s", p.code, p.body)
	}
	if apps, err := parseApps(out.File); err != nil || len(apps) != 2 {
		t.Fatalf("the applications must stay: %v %v", apps, err)
	}
	for _, bad := range []map[string]any{{"secret_files": "maybe"}, {"secret_files": 1}, {}, {"secret_files": "off", "x": "y"}} {
		if p := r.do("POST", "/api/deception/preview", bad, ck, nil); p.code != 400 && p.code != 422 {
			t.Errorf("%v accepted: %d", bad, p.code)
		}
	}
	if p := r.do("GET", "/api/deception", nil, nil, nil); p.code != 401 {
		t.Errorf("no session: %d", p.code)
	}
}
