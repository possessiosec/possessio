// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/ban"
	"possessiosec.com/possessio/go/console/collectorlog"
	"possessiosec.com/possessio/go/console/internal/softauthn"
)

func newBanRig(t *testing.T, banEnv string) (*rig, *http.Cookie, string) {
	t.Helper()
	dir := t.TempDir()
	apps := filepath.Join(dir, "apps.env")
	if err := os.WriteFile(apps, []byte(appsEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	bf := filepath.Join(dir, "ban.env")
	if banEnv != "" {
		if err := os.WriteFile(bf, []byte(banEnv), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clk := &clock{t: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	st := collectorlog.NewStore()
	srv, err := New(Config{Origin: origin, StateDir: dir, Store: st, Source: collectorlog.NewTailer(filepath.Join(dir, "none.jsonl"), st),
		Heartbeat: time.Minute, Now: clk.now, Log: &strings.Builder{}, AppsFile: apps, BanFile: bf})
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, srv: srv, h: srv.Handler(), clk: clk, store: st, dir: dir}
	return r, r.enroll(softauthn.New("localhost", origin), "ana"), dir
}

func banBody() map[string]any {
	return map[string]any{"edge": true, "nginx": false, "nginx_log": "/var/log/nginx/error.log", "jails": []string{"nginx-botsearch"},
		"maxretry": 3, "findtime": 600, "bantime": 3600, "local": true, "cloudflare": true, "zone": "0123456789abcdef0123456789abcdef",
		"mode": "block", "ignore": []string{"203.0.113.0/24"}, "nginx_client_ip": "direct", "nginx_header": "cf-connecting-ip",
		"nginx_proxies": []string{}, "edge_client_ip": "cloudflare", "edge_proxies": []string{}, "edge_hops": 0}
}

// BK-CO29: the screen reads ban.env (or offers the defaults), prepares ban.env and, when the edge client setting
// changes, the new apps.env with the same applications. Nothing is written on the server.
func TestBanViewAndPreview(t *testing.T) {
	r, ck, dir := newBanRig(t, "")
	v := r.do("GET", "/api/ban", nil, ck, nil)
	if v.code != 200 || !strings.Contains(string(v.body), `"exists":false`) || !strings.Contains(string(v.body), `"edge_client":{"mode":"direct"}`) {
		t.Fatalf("%d %s", v.code, v.body)
	}
	p := r.do("POST", "/api/ban/preview", banBody(), ck, nil)
	if p.code != 200 {
		t.Fatalf("%d %s", p.code, p.body)
	}
	var out struct {
		File        string     `json:"file"`
		Files       []ban.File `json:"files"`
		Command     string     `json:"command"`
		AppsFile    string     `json:"apps_file"`
		AppsCommand string     `json:"apps_command"`
		Warnings    []string   `json:"warnings"`
	}
	if err := json.Unmarshal(p.body, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := ban.ParseEnv(out.File); err != nil {
		t.Fatalf("prepared ban.env does not parse: %v\n%s", err, out.File)
	}
	if out.Command != ban.Command || len(out.Files) != 6 {
		t.Fatalf("command %q files %d", out.Command, len(out.Files))
	}
	if !strings.Contains(out.AppsFile, "POSSESSIO_EDGE_CLIENT_IP=cloudflare\n") || out.AppsCommand != AppsCommand {
		t.Fatalf("apps.env with the edge client: %q", out.AppsFile)
	}
	if apps, err := parseApps(out.AppsFile); err != nil || len(apps) != 2 {
		t.Fatalf("the applications must stay: %v %v", apps, err)
	}
	if strings.Join(out.Warnings, ",") != "zone_wide,origin_shared" {
		t.Fatalf("warnings %v", out.Warnings)
	}
	if b, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "apps.env"))); string(b) != appsEnv {
		t.Fatal("the console must never write apps.env")
	}
	if _, err := os.Stat(filepath.Join(dir, "ban.env")); err == nil {
		t.Fatal("the console must never write ban.env")
	}
	// the apps screen keeps the edge client setting that is in the file
	_ = os.WriteFile(filepath.Join(dir, "apps.env"), []byte(appsEnv+"POSSESSIO_EDGE_CLIENT_IP=cloudflare\n"), 0o600)
	list := []map[string]any{{"name": "dvwa", "host": "dvwa.example.com", "scheme": "http", "internal": "10.0.0.10", "port": 80, "prefix": "/"}}
	a := r.do("POST", "/api/apps/preview", map[string]any{"apps": list}, ck, nil)
	if a.code != 200 || !strings.Contains(string(a.body), `POSSESSIO_EDGE_CLIENT_IP=cloudflare\n`) {
		t.Fatalf("apps preview dropped the edge client: %d %s", a.code, a.body)
	}
	// same edge setting: no new apps.env
	p = r.do("POST", "/api/ban/preview", banBody(), ck, nil)
	if p.code != 200 || strings.Contains(string(p.body), "apps_file") {
		t.Fatalf("unchanged edge must not hand a new apps.env: %s", p.body)
	}
}

// BK-CO29, BK-BAN19: behind Cloudflare the screen prepares cloudflare.env (zone and the applications' names) and
// its commands, and the edge's proof mode goes into apps.env; proof without Cloudflare is refused.
func TestBanOriginProof(t *testing.T) {
	r, ck, dir := newBanRig(t, "")
	_ = os.WriteFile(filepath.Join(dir, "apps.env"), []byte(appsEnv+"POSSESSIO_EDGE_CLIENT_IP=cloudflare\n"), 0o600)
	b := banBody()
	b["edge_origin_proof"] = "log"
	p := r.do("POST", "/api/ban/preview", b, ck, nil)
	var out struct {
		AppsFile string   `json:"apps_file"`
		CFFile   string   `json:"cloudflare_file"`
		CFCmd    string   `json:"cloudflare_command"`
		CFTok    string   `json:"cloudflare_token_command"`
		Warnings []string `json:"warnings"`
	}
	if p.code != 200 || json.Unmarshal(p.body, &out) != nil {
		t.Fatalf("%d %s", p.code, p.body)
	}
	if !strings.Contains(out.AppsFile, "POSSESSIO_EDGE_ORIGIN_PROOF=log\n") {
		t.Fatalf("apps.env without the proof mode: %q", out.AppsFile)
	}
	cf, err := ban.ParseCFEnv(out.CFFile)
	if err != nil || cf.Zone != "0123456789abcdef0123456789abcdef" || len(cf.Hosts) != 2 {
		t.Fatalf("cloudflare.env: %v %q", err, out.CFFile)
	}
	if out.CFCmd != ban.OriginCommand || out.CFTok != ban.OriginAuthCmd {
		t.Fatal("commands")
	}
	for _, w := range out.Warnings {
		if w == "origin_shared" {
			t.Fatal("origin_shared with proof on")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "cloudflare.env")); err == nil {
		t.Fatal("the console must never write cloudflare.env")
	}
	for _, bad := range []map[string]any{{"edge_client_ip": "direct", "edge_origin_proof": "log"}, {"edge_origin_proof": "always"}} {
		b := banBody()
		for k, v := range bad {
			b[k] = v
		}
		if x := r.do("POST", "/api/ban/preview", b, ck, nil); x.code != 422 {
			t.Fatalf("accepted %v: %d", bad, x.code)
		}
	}
}

// BK-CO29, BK-BAN02: a token (or any unknown field) is refused; invalid settings are refused with the field.
func TestBanPreviewRefusals(t *testing.T) {
	r, ck, _ := newBanRig(t, "POSSESSIO_BAN_EDGE=on\n")
	v := r.do("GET", "/api/ban", nil, ck, nil)
	if v.code != 200 || !strings.Contains(string(v.body), `"exists":true`) {
		t.Fatalf("%d %s", v.code, v.body)
	}
	cases := map[string]func(m map[string]any){
		"token field": func(m map[string]any) { m["token"] = "tok_SECRET_value_1234567890abcdef" },
		"sshd":        func(m map[string]any) { m["jails"] = []string{"sshd"} },
		"zone":        func(m map[string]any) { m["zone"] = "nope" },
		"wide ignore": func(m map[string]any) { m["ignore"] = []string{"0.0.0.0/0"} },
		"edge proxies v6": func(m map[string]any) {
			m["edge_client_ip"] = "proxies"
			m["edge_proxies"] = []string{"2001:db8::/32"}
			m["edge_hops"] = 1
		},
		"edge wide": func(m map[string]any) {
			m["edge_client_ip"] = "proxies"
			m["edge_proxies"] = []string{"0.0.0.0/0"}
			m["edge_hops"] = 1
		},
		"missing field": func(m map[string]any) { delete(m, "edge") },
		"wrong type":    func(m map[string]any) { m["maxretry"] = "3" },
		"log path":      func(m map[string]any) { m["nginx"] = true; m["nginx_log"] = "/var/log/../../etc/shadow" },
		"nginx no proxies": func(m map[string]any) {
			m["nginx"] = true
			m["nginx_client_ip"] = "proxies"
			m["nginx_header"] = "x-forwarded-for"
		},
	}
	for name, f := range cases {
		m := banBody()
		f(m)
		p := r.do("POST", "/api/ban/preview", m, ck, nil)
		if p.code == 200 {
			t.Errorf("%s: accepted", name)
		}
		if strings.Contains(string(p.body), "tok_") {
			t.Errorf("%s: answer echoes the token", name)
		}
	}
	m := banBody()
	m["edge_client_ip"] = "direct"
	p := r.do("POST", "/api/ban/preview", m, ck, nil)
	if p.code != 200 || !strings.Contains(string(p.body), "edge_direct") {
		t.Fatalf("direct edge behind Cloudflare must warn: %s", p.body)
	}
}

// Valor-limite dos inteiros do formulário (CodeQL go/incorrect-integer-conversion): 2^31-1 passa, 2^31 recusa.
func TestBanInputIntBoundary(t *testing.T) {
	in := func(n string) string {
		return `{"edge":false,"nginx":false,"local":true,"cloudflare":false,"maxretry":` + n +
			`,"findtime":600,"bantime":` + n + `,"nginx_client_ip":"direct","edge_client_ip":"direct"}`
	}
	s, _, err := parseBanInput(in("2147483647"))
	if err != nil || s.MaxRetry != 2147483647 || s.BanTime != 2147483647 {
		t.Fatalf("2^31-1: %v %+v", err, s)
	}
	for _, bad := range []string{"2147483648", "-1"} {
		if _, _, err := parseBanInput(in(bad)); err == nil {
			t.Fatalf("%s aceito", bad)
		}
	}
}
