// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BK-TRAP15, BK-TRAP24: what the edge diverts gets only fabricated content. Real files with a marker sit in the
// working directory, its parent and the state directory; no path, encoded or not, and no method brings them back.
func TestTrapNeverServesARealFile(t *testing.T) {
	const marker = "REAL-FILE-0a1b2c3d4e5f"
	dir := t.TempDir()
	work := filepath.Join(dir, "www")
	for _, f := range []string{"www/.env", "www/.git/config", "www/.git/HEAD", "www/backup.sql", ".env", "www/etc/passwd"} {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(marker+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(work)
	h, _ := newTest(t)
	paths := []string{
		"/.env", "/.ENV", "/.env.local", "/.git/config", "/.git/HEAD", "/.GIT/config", "/backup.sql", "//.env",
		"/foo/..;/.env", "/.git/..;/..;/.env", "/.git/%2e%2e/%2e%2e/.env", "/.git/..%2f..%2f.env", "/.git/%2E%2E%2F.env",
		"/.git/../../.env", "/.git/../../../etc/passwd", "/%2e%2e/%2e%2e/.env", "/.git/objects/../../backup.sql",
		"/.git/config%00", "/.git/config?x=1",
	}
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost} {
		for _, p := range paths {
			r := httptest.NewRequest(m, "http://trap"+strings.Replace(p, "%00", "%2500", 1), nil)
			r.Header.Set(TrapClientHeader, "198.51.100.30")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if strings.Contains(w.Body.String(), marker) {
				t.Fatalf("%s %s served a real file: %d %.200s", m, p, w.Code, w.Body.String())
			}
		}
	}
	// and the fake one is there: the jail answered, it did not just fail
	r := httptest.NewRequest(http.MethodGet, "http://trap/.env", nil)
	r.Header.Set(TrapClientHeader, "198.51.100.31")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "=") || strings.Contains(w.Body.String(), marker) {
		t.Fatalf("fake .env: %d %.200s", w.Code, w.Body.String())
	}
}
