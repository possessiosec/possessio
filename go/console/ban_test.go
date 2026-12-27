// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"fmt"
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
	if out.Command != ban.Command || len(out.Files) != 7 {
		t.Fatalf("command %q files %d", out.Command, len(out.Files))
	}
	if !strings.Contains(out.AppsFile, "POSSESSIO_EDGE_CLIENT_IP=cloudflare\n") || out.AppsCommand != AppsCommand {
		t.Fatalf("apps.env with the edge client: %q", out.AppsFile)
	}
	if apps, err := parseApps(out.AppsFile); err != nil || len(apps) != 2 {
		t.Fatalf("the applications must stay: %v %v", apps, err)
	}
	if strings.Join(out.Warnings, ",") != "origin_shared" {
		t.Fatalf("warnings %v", out.Warnings)
	}
	// BK-BAN33: a new preparation limits the Cloudflare ban to the applications' public names
	if !strings.Contains(out.File, "POSSESSIO_BAN_CF_SCOPE=hosts\nPOSSESSIO_BAN_CF_HOSTS=dvwa.example.com,api.example.com\n") {
		t.Fatalf("ban.env without the hosts scope: %s", out.File)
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
	s, _, _, err := parseBanInput(in("2147483647"))
	if err != nil || s.MaxRetry != 2147483647 || s.BanTime != 2147483647 {
		t.Fatalf("2^31-1: %v %+v", err, s)
	}
	for _, bad := range []string{"2147483648", "-1"} {
		if _, _, _, err := parseBanInput(in(bad)); err == nil {
			t.Fatalf("%s aceito", bad)
		}
	}
}

// S-0066, BK-TRAP05, BK-TRAP06: the ban screen prepares the decoy: ban.env with the decoy jail, apps.env with the
// decoy name (the applications stay) and cloudflare-trap.env for the DNS record; the other screens keep the decoy.
func TestBanTrap(t *testing.T) {
	r, ck, dir := newBanRig(t, "")
	_ = os.WriteFile(filepath.Join(dir, "apps.env"), []byte(appsEnv+"POSSESSIO_EDGE_CLIENT_IP=cloudflare\n"), 0o600)
	b := banBody()
	b["trap"], b["trap_bantime"] = true, 1800
	b["trap_host"], b["trap_target"] = "Staging.example.com", "203.0.113.10"
	p := r.do("POST", "/api/ban/preview", b, ck, nil)
	var out struct {
		File     string   `json:"file"`
		AppsFile string   `json:"apps_file"`
		TrapFile string   `json:"trap_file"`
		TrapCmd  string   `json:"trap_command"`
		TrapTok  string   `json:"trap_token_command"`
		Warnings []string `json:"warnings"`
	}
	if p.code != 200 || json.Unmarshal(p.body, &out) != nil {
		t.Fatalf("%d %s", p.code, p.body)
	}
	if s, err := ban.ParseEnv(out.File); err != nil || !s.Trap || s.TrapBanTime != 1800 {
		t.Fatalf("ban.env: %v %q", err, out.File)
	}
	if !strings.Contains(out.AppsFile, "POSSESSIO_EDGE_TRAP_HOST=staging.example.com\n") {
		t.Fatalf("apps.env without the decoy: %q", out.AppsFile)
	}
	if apps, err := parseApps(out.AppsFile); err != nil || len(apps) != 2 {
		t.Fatalf("the applications must stay: %v %v", apps, err)
	}
	ts, err := ban.ParseTrapEnv(out.TrapFile)
	if err != nil || ts.Host != "staging.example.com" || ts.Target.String() != "203.0.113.10" {
		t.Fatalf("cloudflare-trap.env: %v %q", err, out.TrapFile)
	}
	if out.TrapCmd != ban.TrapCommand || out.TrapTok != ban.TrapAuthCmd || strings.Contains(string(p.body), "token\":\"") {
		t.Fatal("commands")
	}
	// BK-TRAP21: the screen offers decoy names from the application names, never an application host
	v := r.do("GET", "/api/ban", nil, ck, nil)
	var view struct {
		Suggest struct {
			Hosts   []string `json:"hosts"`
			Command string   `json:"command"`
		} `json:"trap_suggest"`
	}
	if v.code != 200 || json.Unmarshal(v.body, &view) != nil || len(view.Suggest.Hosts) != 5 || view.Suggest.Command != ban.TrapSuggestCmd {
		t.Fatalf("suggestion: %d %s", v.code, v.body)
	}
	for _, h := range view.Suggest.Hosts {
		if !strings.HasSuffix(h, ".example.com") || strings.Contains(appsEnv, "="+h+"\n") || ban.ValidTrapHost(h) != nil {
			t.Fatalf("suggested %q", h)
		}
	}
	// the decoy is in the file now: the front screen and the apps screen keep it
	_ = os.WriteFile(filepath.Join(dir, "apps.env"), []byte(out.AppsFile), 0o600)
	list := []map[string]any{{"name": "dvwa", "host": "dvwa.example.com", "scheme": "http", "internal": "10.0.0.10", "port": 80, "prefix": "/"}}
	if a := r.do("POST", "/api/apps/preview", map[string]any{"apps": list}, ck, nil); a.code != 200 || !strings.Contains(string(a.body), `POSSESSIO_EDGE_TRAP_HOST=staging.example.com\n`) {
		t.Fatalf("apps preview dropped the decoy: %d %s", a.code, a.body)
	}
	if f := r.do("POST", "/api/front/preview", map[string]any{"provider": "none"}, ck, nil); f.code != 200 || !strings.Contains(string(f.body), `POSSESSIO_EDGE_TRAP_HOST=staging.example.com\n`) {
		t.Fatalf("front preview dropped the decoy: %s", f.body)
	}
	// a ban body without trap_host keeps the decoy as it is
	b2 := banBody()
	if p := r.do("POST", "/api/ban/preview", b2, ck, nil); p.code != 200 || strings.Contains(string(p.body), "apps_file") {
		t.Fatalf("a body without the decoy must not change apps.env: %s", p.body)
	}
	// refusals: a name that gives the bait away, the name of an application, a private target, the decoy without a name
	for name, mut := range map[string]func(map[string]any){
		"giveaway":    func(m map[string]any) { m["trap_host"] = "honeypot.example.com" },
		"application": func(m map[string]any) { m["trap_host"] = "dvwa.example.com" },
		"private":     func(m map[string]any) { m["trap_target"] = "10.0.0.1" },
		"mode":        func(m map[string]any) { m["trap_mode"] = "proxy" },
	} {
		m := banBody()
		m["trap"], m["trap_host"], m["trap_target"] = true, "staging.example.com", "203.0.113.10"
		mut(m)
		if p := r.do("POST", "/api/ban/preview", m, ck, nil); p.code == 200 {
			t.Errorf("%s: accepted", name)
		}
	}
	m := banBody()
	m["trap"], m["trap_host"] = true, ""
	if p := r.do("POST", "/api/ban/preview", m, ck, nil); p.code != 200 || !strings.Contains(string(p.body), "trap_no_host") {
		t.Fatalf("decoy jail without a name: %d %s", p.code, p.body)
	}
}

// BK-BAN33, BK-BAN34: the scope of the Cloudflare ban. Zone is still possible and warns; names typed in replace the
// applications' names and go through the same check, so nothing can be injected into the rule expression.
func TestBanPreviewScope(t *testing.T) {
	r, ck, _ := newBanRig(t, "")
	b := banBody()
	b["cf_scope"] = "zone"
	p := r.do("POST", "/api/ban/preview", b, ck, nil)
	if p.code != 200 || !strings.Contains(string(p.body), `"zone_wide"`) || !strings.Contains(string(p.body), `POSSESSIO_BAN_CF_SCOPE=zone\n`) ||
		strings.Contains(string(p.body), "CF_HOSTS") {
		t.Fatalf("zone scope: %d %s", p.code, p.body)
	}
	b = banBody()
	b["cf_hosts"] = []string{"ctf-a.example.com"}
	p = r.do("POST", "/api/ban/preview", b, ck, nil)
	if p.code != 200 || !strings.Contains(string(p.body), `POSSESSIO_BAN_CF_HOSTS=ctf-a.example.com\n`) {
		t.Fatalf("typed hosts: %d %s", p.code, p.body)
	}
	for _, h := range []string{`a.example.com" or ip.src ne 1.1.1.1 or "`, "A.example.com", "a.example.com}", "a b.example.com", "*.example.com", "a.example.com:443"} {
		b = banBody()
		b["cf_hosts"] = []string{h}
		if p = r.do("POST", "/api/ban/preview", b, ck, nil); p.code == 200 {
			t.Errorf("host %q accepted: %s", h, p.body)
		}
	}
	b = banBody()
	b["cf_scope"] = "everything"
	if p = r.do("POST", "/api/ban/preview", b, ck, nil); p.code != 422 {
		t.Errorf("unknown scope: %d %s", p.code, p.body)
	}
}

// BK-BAN33, BK-BAN36: the screen says when the ban.env in force bans on the whole zone: a file from before the scope
// existed (its own warning) or the zone chosen explicitly. A hosts ban.env and a missing file warn nothing.
func TestBanViewWarnsZoneInForce(t *testing.T) {
	old := "POSSESSIO_BAN_EDGE=on\nPOSSESSIO_BAN_CF=on\nPOSSESSIO_BAN_CF_ZONE=0123456789abcdef0123456789abcdef\n"
	for _, tc := range []struct{ env, want string }{
		{old, `"warnings":["zone_implicit"]`},
		{old + "POSSESSIO_BAN_CF_SCOPE=zone\n", `"warnings":["zone_wide"]`},
		{old + "POSSESSIO_BAN_CF_SCOPE=hosts\nPOSSESSIO_BAN_CF_HOSTS=dvwa.example.com\n", `"warnings":null`},
		{"", `"warnings":null`},
	} {
		r, ck, _ := newBanRig(t, tc.env)
		v := r.do("GET", "/api/ban", nil, ck, nil)
		if v.code != 200 || !strings.Contains(string(v.body), tc.want) {
			t.Errorf("%q: %d %s", tc.env, v.code, v.body)
		}
	}
	js, err := os.ReadFile("static/i18n.js")
	if err != nil || strings.Count(string(js), "'ban.warn.zone_implicit'") != 2 {
		t.Fatal("ban.warn.zone_implicit must exist in both languages")
	}
}

// BK-BAN33, BK-BAN39: up to 128 names typed in (one per application, the ceiling of BK-CD92) go into ban.env; 129 is
// refused; the other lists keep their 32 items.
func TestBanPreviewHostsCeiling(t *testing.T) {
	r, ck, _ := newBanRig(t, "")
	hosts := func(n int) []string {
		var out []string
		for i := 1; i <= n; i++ {
			out = append(out, fmt.Sprintf("app%03d.example.com", i))
		}
		return out
	}
	b := banBody()
	b["cf_hosts"] = hosts(128)
	if p := r.do("POST", "/api/ban/preview", b, ck, nil); p.code != 200 || !strings.Contains(string(p.body), "app128.example.com") {
		t.Fatalf("128 names: %d %s", p.code, p.body)
	}
	b = banBody()
	b["cf_hosts"] = hosts(129)
	if p := r.do("POST", "/api/ban/preview", b, ck, nil); p.code == 200 {
		t.Fatalf("129 names accepted")
	}
	b = banBody()
	var jails []string
	for i := range 33 {
		jails = append(jails, fmt.Sprintf("jail-%d", i))
	}
	b["jails"] = jails
	if p := r.do("POST", "/api/ban/preview", b, ck, nil); p.code != http.StatusBadRequest {
		t.Fatalf("33 jails: %d %s", p.code, p.body)
	}
}
