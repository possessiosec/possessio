// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// wafDown is a Cloudflare API whose rulesets API answers status to everything (403: a token without Zone WAF) while
// the IP Access rules work; it records each request.
func wafDown(t *testing.T, status int) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	seen := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		*seen = append(*seen, q.Method+" "+q.URL.Path)
		ok := func(result any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result,
				"result_info": map[string]any{"page": 1, "total_pages": 1}})
		}
		switch {
		case strings.Contains(q.URL.Path, "/rulesets"):
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 10000, "message": "Authentication error"}}, "result": nil})
		case q.Method == http.MethodGet:
			ok([]any{})
		default:
			ok(map[string]any{"id": "0123456789abcdef0123456789abcdef"})
		}
	}))
	return srv, seen
}

// BK-BAN36, ST-1255: when the custom rules fail, the ban and the reconciliation still block on the whole zone, exit 0
// for fail2ban, and write a warning with the reason to its log; never a silent fallback.
func TestHostsFallbackWarnsWithReason(t *testing.T) {
	d := setup(t)
	if err := os.WriteFile(filepath.Join(d, "ban.env"), []byte(hostsEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, seen := wafDown(t, 403)
	defer srv.Close()
	lock := filepath.Join(d, "cfban.lock")
	code, out, errOut := call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-api", srv.URL, "-lock", lock, "-jail", "possessio-edge", "198.51.100.9")
	if code != 0 || !strings.Contains(out, "whole zone (fallback)") || !strings.Contains(errOut, "warning") || !strings.Contains(errOut, "403") {
		t.Fatalf("ban: %d %q %q", code, out, errOut)
	}
	if !strings.Contains(strings.Join(*seen, " "), "POST /zones/0123456789abcdef0123456789abcdef/firewall/access_rules/rules") {
		t.Fatalf("no IP Access rule: %v", *seen)
	}
	var o, e bytes.Buffer
	code = run([]string{"sync", "-env", d + "/ban.env", "-token", d + "/token", "-api", srv.URL, "-lock", lock, "-jail", "possessio-edge"},
		strings.NewReader("198.51.100.9\n198.51.100.10\n"), &o, &e, time.Now)
	if code != 0 || !strings.Contains(o.String(), "whole zone 2") || !strings.Contains(e.String(), "2 address(es) still banned on the whole zone") ||
		!strings.Contains(e.String(), "403") {
		t.Fatalf("sync: %d %q %q", code, o.String(), e.String())
	}
	if strings.Contains(out+errOut+o.String()+e.String(), tok) {
		t.Fatal("the token leaked into the output")
	}
}

// BK-BAN36, ST-1255: the default lock lives only in a directory no other local user can write (a lock file another
// user creates first in /run/lock or /tmp would stop every ban); a ban that cannot get the lock in time still blocks,
// on the whole zone, with a warning, while unban and sync fail for fail2ban and the timer to retry.
func TestLockDirAndBusyLock(t *testing.T) {
	closed := t.TempDir() // os.MkdirTemp: 0700
	want := filepath.Join(closed, "possessio-cfban.lock")
	if p := lockPathIn([]string{filepath.Join(closed, "missing"), d0(t), closed}); p != want {
		t.Fatalf("lock path: %q", p)
	}
	// /tmp is writable by every local user (1777) on Linux and macOS: never the lock's directory
	if fi, err := os.Stat("/tmp"); err == nil && fi.Mode().Perm()&0o002 != 0 {
		if p := lockPathIn([]string{"/tmp", closed}); p != want {
			t.Fatalf("a world-writable directory must not hold the lock: %q", p)
		}
		if p := lockPathIn([]string{"/tmp"}); p != "" {
			t.Fatalf("only a world-writable directory: %q", p)
		}
	} else {
		t.Errorf("/tmp is not world-writable here (%v); the check above did not run", err)
	}
	if p := defaultLockPath(); strings.HasPrefix(p, "/run/lock/") || strings.HasPrefix(p, "/tmp/") {
		t.Fatalf("default lock in a shared directory: %s", p)
	}

	d := setup(t)
	if err := os.WriteFile(filepath.Join(d, "ban.env"), []byte(hostsEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, seen := wafDown(t, 200)
	defer srv.Close()
	lock := filepath.Join(d, "cfban.lock")
	unlock, err := lockFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	saved := lockWait
	lockWait = 300 * time.Millisecond
	defer func() { lockWait = saved }()
	code, out, errOut := call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-api", srv.URL, "-lock", lock, "-jail", "possessio-edge", "198.51.100.9")
	if code != 0 || !strings.Contains(out, "whole zone (fallback)") || !strings.Contains(errOut, "busy") {
		t.Fatalf("ban with the lock held: %d %q %q", code, out, errOut)
	}
	for _, r := range *seen {
		if strings.Contains(r, "/rulesets") {
			t.Fatalf("a custom rule was touched without the lock: %v", *seen)
		}
	}
	if code, _, errOut = call("unban", "-env", d+"/ban.env", "-token", d+"/token", "-api", srv.URL, "-lock", lock, "-jail", "possessio-edge", "198.51.100.9"); code != 1 || !strings.Contains(errOut, "busy") {
		t.Fatalf("unban with the lock held: %d %q", code, errOut)
	}
}

// d0 is a file where a directory is expected: never the lock's directory.
func d0(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
