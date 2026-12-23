// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const hostsEnv = env + `POSSESSIO_BAN_CF_SCOPE=hosts
POSSESSIO_BAN_CF_HOSTS=ctf-a.example.com,ctf-b.example.com
`

// BK-BAN33, BK-BAN36, ST-1255: with the hosts scope the helper writes a custom rule limited to the names (the
// entrypoint is created with POST when the zone has none), never an IP Access rule; the token still goes only in the
// header; the lock is taken and a link as lock file is refused.
func TestBanHostsScope(t *testing.T) {
	d := setup(t)
	if err := os.WriteFile(filepath.Join(d, "ban.env"), []byte(hostsEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen, bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, q.Method+" "+q.URL.RequestURI())
		raw, _ := io.ReadAll(q.Body)
		bodies = append(bodies, string(raw))
		if q.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(401)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{}, "result": nil})
			return
		}
		if q.Method == http.MethodGet {
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 10003, "message": "no entrypoint"}}, "result": nil})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{},
			"result": map[string]any{"id": "0123456789abcdef0123456789abcdef", "rules": []any{}}})
	}))
	defer srv.Close()
	lock := filepath.Join(d, "cfban.lock")
	code, out, errOut := call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-api", srv.URL, "-lock", lock, "-jail", "possessio-edge", "198.51.100.9")
	if code != 0 || !strings.Contains(out, "on 2 host name(s)") {
		t.Fatalf("ban: %d %s %s", code, out, errOut)
	}
	if len(seen) != 2 || seen[0] != "GET /zones/0123456789abcdef0123456789abcdef/rulesets/phases/http_request_firewall_custom/entrypoint" ||
		seen[1] != "POST /zones/0123456789abcdef0123456789abcdef/rulesets" {
		t.Fatalf("requests: %v", seen)
	}
	want := `(ip.src in {198.51.100.9} and http.host in {\"ctf-a.example.com\" \"ctf-b.example.com\"})`
	if !strings.Contains(bodies[1], want) || !strings.Contains(bodies[1], `"phase":"http_request_firewall_custom"`) || strings.Contains(bodies[1], tok) {
		t.Fatalf("body: %s", bodies[1])
	}
	for _, s := range seen {
		if strings.Contains(s, "access_rules") || strings.Contains(s, tok) {
			t.Fatalf("hosts scope must not touch IP Access rules nor carry the token in the URL: %s", s)
		}
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatalf("the hosts scope takes the lock: %v", err)
	}
	// a lock file that is a link is refused (another user could plant it)
	bad := filepath.Join(d, "link.lock")
	_ = os.Symlink(filepath.Join(d, "token"), bad)
	if code, _, e := call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-api", srv.URL, "-lock", bad, "-jail", "possessio-edge", "198.51.100.9"); code != 1 || !strings.Contains(e, "lock file") {
		t.Fatalf("link as lock: %d %s", code, e)
	}
}

// BK-BAN33: a ban.env written before the scope existed stays on the whole zone, and check says so.
func TestCheckSaysImplicitZone(t *testing.T) {
	d := setup(t)
	code, out, errOut := call("check", d+"/ban.env")
	if code != 0 || !strings.Contains(out, "ok:") || !strings.Contains(errOut, "scope=zone") || !strings.Contains(errOut, "POSSESSIO_BAN_CF_SCOPE") {
		t.Fatalf("check: %d %s %s", code, out, errOut)
	}
	if err := os.WriteFile(filepath.Join(d, "ban.env"), []byte(hostsEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut = call("check", d+"/ban.env"); code != 0 || !strings.Contains(errOut, "scope=hosts: ctf-a.example.com,ctf-b.example.com") {
		t.Fatalf("check hosts: %d %s", code, errOut)
	}
}
