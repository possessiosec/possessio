// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

// The console writes a hashed single-use code and the admin's decision with
// the request's fingerprint; it never registers a key (BK-CO21).
func TestAgentEnrollmentConsoleSide(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	dir := t.TempDir()
	for _, s := range []string{"codes", "pending", "approved", "refused", "enrolled"} {
		if err := os.MkdirAll(filepath.Join(dir, s), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.srv.cfg.EnrollDir, r.srv.cfg.CollectorURL, r.srv.cfg.CollectorPin = dir, "https://collector.example.com:8443", strings.Repeat("ab", 32)
	res := r.do("POST", "/api/agents/code", map[string]bool{"fence": true}, c, nil)
	code := field(t, res.body, "code")
	if res.code != 200 || !regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){4}-[A-Z2-7]{6}$`).MatchString(code) {
		t.Fatalf("code %d %s", res.code, res.body)
	}
	b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "codes", hashAgentCode(code)+".json")))
	if err != nil || strings.Contains(string(b), code) || !strings.Contains(string(b), `"fence":true`) {
		t.Fatalf("code file %s %v", b, err)
	}
	// the collector wrote a pending request
	if err := os.WriteFile(filepath.Join(dir, "pending", "web-01.json"), []byte(`{"id":"web-01","fingerprint":"0011aabb","os":"linux","status":"pending","at":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Pending []AgentRequest `json:"pending"`
	}
	if err := json.Unmarshal(r.do("GET", "/api/agents", nil, c, nil).body, &list); err != nil || len(list.Pending) != 1 || list.Pending[0].Finger != "0011aabb" {
		t.Fatalf("pending %+v %v", list, err)
	}
	if code := r.do("POST", "/api/agents/decide", map[string]interface{}{"id": "ghost", "approve": true}, c, nil).code; code != http.StatusNotFound {
		t.Fatalf("decide unknown: %d", code)
	}
	if code := r.do("POST", "/api/agents/decide", map[string]interface{}{"id": "web-01", "approve": true}, c, nil).code; code != 200 {
		t.Fatalf("decide: %d", code)
	}
	b, _ = os.ReadFile(filepath.Clean(filepath.Join(dir, "approved", "web-01.json")))
	if !strings.Contains(string(b), `"fingerprint":"0011aabb"`) || !strings.Contains(string(b), `"by":"operador"`) {
		t.Fatalf("approval %s", b)
	}
	if !strings.Contains(r.log.String(), `"event":"agent_approve"`) {
		t.Fatalf("not audited: %s", r.log)
	}
}

func TestPackagesListedWithHash(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "possessio-sensor_0.1.0-1_amd64.deb"), []byte("pkg"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.PackagesDir = dir
	res := r.do("GET", "/api/packages", nil, c, nil)
	if !strings.Contains(string(res.body), `"sha256":"`) || strings.Contains(string(res.body), "notes.txt") {
		t.Fatalf("%s", res.body)
	}
	if d := r.do("GET", "/pkg/possessio-sensor_0.1.0-1_amd64.deb", nil, c, nil); d.code != 200 || string(d.body) != "pkg" {
		t.Fatalf("download %d", d.code)
	}
	if d := r.do("GET", "/pkg/possessio-sensor_0.1.0-1_amd64.deb", nil, nil, nil); d.code != http.StatusUnauthorized {
		t.Fatalf("download without session: %d", d.code)
	}
	if d := r.do("GET", "/pkg/notes.txt", nil, c, nil); d.code != http.StatusNotFound {
		t.Fatalf("other file: %d", d.code)
	}
}
