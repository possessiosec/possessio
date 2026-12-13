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

const tok = "tok_SECRET_value_1234567890abcdef"

const env = `POSSESSIO_BAN_EDGE=on
POSSESSIO_BAN_CF=on
POSSESSIO_BAN_CF_ZONE=0123456789abcdef0123456789abcdef
POSSESSIO_BAN_IGNORE=203.0.113.0/24
`

type rec struct {
	mu   sync.Mutex
	seen []string
	auth []string
}

func fakeAPI(t *testing.T, r *rec, status int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		r.seen = append(r.seen, q.Method+" "+q.URL.RequestURI())
		r.auth = append(r.auth, q.Header.Get("Authorization"))
		r.mu.Unlock()
		w.WriteHeader(status)
		ok := status/100 == 2
		res := any([]any{})
		if q.Method == http.MethodPost {
			res = map[string]any{"id": "0123456789abcdef0123456789abcdef"}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": ok, "errors": []map[string]any{{"code": 10000, "message": "Authentication error"}},
			"result": res, "result_info": map[string]any{"page": 1, "total_pages": 1}})
	}))
}

func setup(t *testing.T) (dir string) {
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ban.env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func call(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := run(args, strings.NewReader(""), &o, &e, time.Now)
	return code, o.String(), e.String()
}

// BK-BAN02, BK-BAN07, BK-BAN08: the token goes only in the header; failures exit 1 without it.
func TestBanThroughAPI(t *testing.T) {
	d := setup(t)
	r := &rec{}
	srv := fakeAPI(t, r, 200)
	defer srv.Close()
	code, out, errOut := call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-api", srv.URL, "-jail", "nginx-x", "198.51.100.9")
	if code != 0 || !strings.Contains(out, "ban 198.51.100.9") {
		t.Fatalf("ban: %d %s %s", code, out, errOut)
	}
	if len(r.seen) != 1 || !strings.HasPrefix(r.seen[0], "POST /zones/0123456789abcdef0123456789abcdef/firewall/access_rules/rules") {
		t.Fatalf("requests: %v", r.seen)
	}
	if r.auth[0] != "Bearer "+tok {
		t.Fatal("token must go in the Authorization header")
	}
	bad := fakeAPI(t, &rec{}, 401)
	defer bad.Close()
	code, out, errOut = call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-api", bad.URL, "-jail", "nginx-x", "198.51.100.9")
	if code != 1 || strings.Contains(out+errOut, "tok_") {
		t.Fatalf("refusal must exit 1 without the token: %d %s %s", code, out, errOut)
	}
}

// BK-BAN04: a spared address never reaches Cloudflare and does not make fail2ban report an error.
func TestSparedNeverReachesAPI(t *testing.T) {
	d := setup(t)
	r := &rec{}
	srv := fakeAPI(t, r, 200)
	defer srv.Close()
	for _, ip := range []string{"203.0.113.5", "10.0.0.1", "162.158.0.1"} {
		code, out, _ := call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-api", srv.URL, "-jail", "nginx-x", ip)
		if code != 0 || !strings.Contains(out, "skipped") {
			t.Fatalf("%s: %d %s", ip, code, out)
		}
	}
	if len(r.seen) != 0 {
		t.Fatalf("spared addresses reached the API: %v", r.seen)
	}
}

func TestRefusals(t *testing.T) {
	d := setup(t)
	if code, _, _ := call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-api", "http://example.com", "-jail", "j", "198.51.100.9"); code != 2 {
		t.Error("plain http to another host must be refused")
	}
	if code, _, _ := call("ban", "-env", d+"/ban.env", "-token", d+"/token", "-jail", "J;rm", "198.51.100.9"); code != 2 {
		t.Error("bad jail must be refused")
	}
	fi, _ := os.Stat(d + "/token")
	_ = os.Chmod(d+"/token", fi.Mode().Perm()|0o040)
	if code, out, errOut := call("verify", "-env", d+"/ban.env", "-token", d+"/token"); code != 2 || strings.Contains(out+errOut, "tok_") {
		t.Errorf("open token file must be refused: %d %s", code, errOut)
	}
}

func TestRender(t *testing.T) {
	d := setup(t)
	out := filepath.Join(d, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, e := call("render", d+"/ban.env", out); code != 0 {
		t.Fatal(e)
	}
	for _, p := range []string{"etc/fail2ban/jail.d/possessio.local", "etc/fail2ban/action.d/possessio-cloudflare.conf", "etc/fail2ban/filter.d/possessio-edge.conf"} {
		if _, err := os.Stat(filepath.Join(out, p)); err != nil {
			t.Errorf("missing %s", p)
		}
	}
	if code, _, _ := call("check", d+"/nope.env"); code != 2 {
		t.Error("missing file must exit 2")
	}
}
