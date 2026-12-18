// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// dnsAPI is a small zone + DNS records API.
type dnsAPI struct {
	mu   sync.Mutex
	recs []map[string]any
	urls []string
}

func (a *dnsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.urls = append(a.urls, r.Method+" "+r.URL.RequestURI())
	out := func(code int, res any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": code == 200, "errors": []any{}, "result": res})
	}
	if r.Header.Get("Authorization") != "Bearer tok_SECRET_value_1234567890abcdef" {
		out(403, nil)
		return
	}
	base := "/zones/" + zone + "/dns_records"
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == "GET" && r.URL.Path == "/zones/"+zone:
		out(200, map[string]any{"id": zone, "name": "example.com"})
	case r.Method == "GET" && r.URL.Path == base:
		l := []any{}
		for _, x := range a.recs {
			if x["name"] == r.URL.Query().Get("name") {
				l = append(l, x)
			}
		}
		out(200, l)
	case r.Method == "POST" && r.URL.Path == base:
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		in["id"] = strings.Repeat("a", 32)
		a.recs = append(a.recs, in)
		out(200, in)
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, base+"/"):
		id := strings.TrimPrefix(r.URL.Path, base+"/")
		for i, x := range a.recs {
			if x["id"] == id {
				a.recs = append(a.recs[:i], a.recs[i+1:]...)
			}
		}
		out(200, map[string]any{"id": id})
	default:
		out(404, nil)
	}
}

func TestTrapCommand(t *testing.T) {
	api := &dnsAPI{}
	srv := httptest.NewServer(api)
	defer srv.Close()
	dir := t.TempDir()
	env := filepath.Join(dir, "cloudflare-trap.env")
	tok := filepath.Join(dir, "cloudflare-trap.token")
	apps := filepath.Join(dir, "apps.env")
	write := func(p, s string, mode os.FileMode) {
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(env, "POSSESSIO_TRAP_ZONE="+zone+"\nPOSSESSIO_TRAP_HOST=admin.example.com\nPOSSESSIO_TRAP_TARGET=203.0.113.10\n", 0o644)
	write(tok, "tok_SECRET_value_1234567890abcdef\n", 0o600)
	write(apps, "POSSESSIO_APPS=1\n", 0o644)
	run1 := func(args ...string) (int, string) {
		var o, e bytes.Buffer
		code := run(append([]string{"trap"}, args...), nil, &o, &e, time.Now)
		return code, o.String() + e.String()
	}
	common := []string{"-env", env, "-token", tok, "-api", srv.URL}
	// BK-TRAP05: the edge must serve the decoy before the record goes up
	if code, out := run1(append([]string{"apply", "-apps", apps}, common...)...); code != 2 || !strings.Contains(out, "apply apps.env first") {
		t.Fatalf("apply without the edge: %d %s", code, out)
	}
	write(apps, "POSSESSIO_APPS=1\nPOSSESSIO_EDGE_TRAP_HOST=admin.example.com\n", 0o644)
	if code, out := run1(append([]string{"check", "-apps", apps}, common...)...); code != 0 {
		t.Fatalf("check: %d %s", code, out)
	}
	if code, out := run1(append([]string{"apply", "-apps", apps}, common...)...); code != 0 || !strings.Contains(out, "created") {
		t.Fatalf("apply: %d %s", code, out)
	}
	if code, out := run1(append([]string{"status"}, common...)...); code != 0 || !strings.Contains(out, "ready") {
		t.Fatalf("status: %d %s", code, out)
	}
	if code, out := run1(append([]string{"off"}, common...)...); code != 0 || !strings.Contains(out, "1 record") {
		t.Fatalf("off: %d %s", code, out)
	}
	if code, _ := run1(append([]string{"status"}, common...)...); code != 1 {
		t.Fatalf("status after off: %d", code)
	}
	if code, _ := run1(append([]string{"apply", "-api", "http://example.com"}, "-env", env, "-token", tok)...); code != 2 {
		t.Fatal("plain http API accepted")
	}
	for _, u := range api.urls {
		if strings.Contains(u, "SECRET") {
			t.Fatalf("token in URL: %s", u)
		}
	}
}
