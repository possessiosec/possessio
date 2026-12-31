// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/ban"
	"possessiosec.com/possessio/go/console/collectorlog"
	"possessiosec.com/possessio/go/console/internal/softauthn"
)

func newFrontRig(t *testing.T) (*rig, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apps.env"), []byte(appsEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "providers"), 0o750); err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
	st := collectorlog.NewStore()
	srv, err := New(Config{Origin: origin, StateDir: dir, Store: st, Source: collectorlog.NewTailer(filepath.Join(dir, "none.jsonl"), st),
		Heartbeat: time.Minute, Now: clk.now, Log: &strings.Builder{}, AppsFile: filepath.Join(dir, "apps.env"),
		BanFile: filepath.Join(dir, "ban.env"), ProvidersDir: filepath.Join(dir, "providers")})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, srv: srv, h: srv.Handler(), clk: clk, store: st, dir: dir}, dir
}

type frontOut struct {
	AppsFile       string   `json:"apps_file"`
	AppsCommand    string   `json:"apps_command"`
	CloudflareFile string   `json:"cloudflare_file"`
	UpdateCommand  string   `json:"update_command"`
	RealIP         string   `json:"realip"`
	Unchanged      bool     `json:"unchanged"`
	Warnings       []string `json:"warnings"`
}

// BK-CO30: the screen shows the provider in front and the state of its updated list; choosing Cloudflare prepares
// the edge lines of apps.env (same applications), cloudflare.env for the proof of origin, the nginx realip with
// CF-Connecting-IP believed only from Cloudflare's ranges, and the update command. Nothing is written on the server.
func TestFrontViewAndPreview(t *testing.T) {
	r, dir := newFrontRig(t)
	ck := r.enroll(softauthn.New("localhost", origin), "ana")
	v := r.do("GET", "/api/front", nil, ck, nil)
	if v.code != 200 || !strings.Contains(string(v.body), `"provider":"none"`) || !strings.Contains(string(v.body), `"source":"embedded"`) {
		t.Fatalf("%d %s", v.code, v.body)
	}
	// provider.sh wrote an updated list and a status from four days ago: the screen says so and calls it stale.
	var list strings.Builder
	for _, p := range ban.CloudflareRanges() {
		list.WriteString(p.String() + "\n")
	}
	pd := filepath.Join(dir, "providers")
	if err := os.WriteFile(filepath.Join(pd, "cloudflare-ips.txt"), []byte(list.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	old := r.clk.now().Add(-96 * time.Hour).UTC().Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(pd, "status"), []byte("provider=cloudflare checked="+old+" result=unchanged list=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v = r.do("GET", "/api/front", nil, ck, nil)
	if !strings.Contains(string(v.body), `"source":"updated"`) || !strings.Contains(string(v.body), `"stale":true`) {
		t.Fatalf("%s", v.body)
	}
	before, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "apps.env")))
	p := r.do("POST", "/api/front/preview", map[string]any{"provider": "cloudflare", "origin_proof": "log", "zone": "0123456789abcdef0123456789abcdef"}, ck, nil)
	if p.code != 200 {
		t.Fatalf("%d %s", p.code, p.body)
	}
	var out frontOut
	if err := json.Unmarshal(p.body, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.AppsFile, "POSSESSIO_EDGE_CLIENT_IP=cloudflare\nPOSSESSIO_EDGE_ORIGIN_PROOF=log\n") ||
		!strings.Contains(out.AppsFile, "POSSESSIO_APP_1_HOST=dvwa.example.com") || out.AppsCommand != AppsCommand {
		t.Fatalf("apps.env:\n%s", out.AppsFile)
	}
	if !strings.Contains(out.CloudflareFile, "dvwa.example.com") || out.UpdateCommand != ProviderUpdateCommand {
		t.Fatalf("cloudflare.env %q update %q", out.CloudflareFile, out.UpdateCommand)
	}
	if !strings.Contains(out.RealIP, "real_ip_header CF-Connecting-IP;") || !strings.Contains(out.RealIP, "set_real_ip_from 173.245.48.0/20;") {
		t.Fatalf("realip:\n%s", out.RealIP)
	}
	for _, w := range []string{"list_stale", "close_origin"} {
		if !slices.Contains(out.Warnings, w) {
			t.Fatalf("warning %s missing: %v", w, out.Warnings)
		}
	}
	if slices.Contains(out.Warnings, "origin_shared") {
		t.Fatalf("proof is on: %v", out.Warnings)
	}
	if after, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "apps.env"))); string(after) != string(before) {
		t.Fatal("the console wrote apps.env")
	}
	// Without proof, Cloudflare's shared addresses are flagged.
	p = r.do("POST", "/api/front/preview", map[string]any{"provider": "cloudflare"}, ck, nil)
	if err := json.Unmarshal(p.body, &out); err != nil || !slices.Contains(out.Warnings, "origin_shared") {
		t.Fatalf("%d %s", p.code, p.body)
	}
	// Choosing nothing in front keeps apps.env as it is.
	p = r.do("POST", "/api/front/preview", map[string]any{"provider": "none"}, ck, nil)
	out = frontOut{}
	if err := json.Unmarshal(p.body, &out); err != nil || !out.Unchanged || out.AppsFile != "" || !strings.Contains(out.RealIP, "chegam direto") {
		t.Fatalf("%d %s", p.code, p.body)
	}
}

// BK-CO30: other proxies use X-Forwarded-For from the right, believed only from the typed ranges, and are flagged as
// kept by hand.
func TestFrontProxies(t *testing.T) {
	r, _ := newFrontRig(t)
	ck := r.enroll(softauthn.New("localhost", origin), "ana")
	p := r.do("POST", "/api/front/preview", map[string]any{"provider": "proxies", "proxies": []string{"198.51.100.0/24"}, "hops": 2}, ck, nil)
	var out frontOut
	if err := json.Unmarshal(p.body, &out); err != nil || p.code != 200 {
		t.Fatalf("%d %s", p.code, p.body)
	}
	if !strings.Contains(out.AppsFile, "POSSESSIO_EDGE_PROXY_CIDRS=198.51.100.0/24\nPOSSESSIO_EDGE_PROXY_HOPS=2\n") ||
		!strings.Contains(out.RealIP, "set_real_ip_from 198.51.100.0/24;\nreal_ip_header X-Forwarded-For;\nreal_ip_recursive on;") ||
		!slices.Contains(out.Warnings, "proxies_manual") || out.UpdateCommand != "" {
		t.Fatalf("%s", p.body)
	}
}

// BK-PM39: the provider an admin declared behind the proxies is read, kept while those proxies stay, and dropped with
// them; what apps.sh refuses is refused.
func TestEdgeProviderKept(t *testing.T) {
	const px = "POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=198.51.100.0/24\nPOSSESSIO_EDGE_PROXY_HOPS=1\n"
	const line = "POSSESSIO_EDGE_PROVIDER=cloudflare\n"
	read := func(text string) (EdgeClient, error) {
		kv, err := readAppsKV(text)
		if err != nil {
			t.Fatal(err)
		}
		return edgeFromKV(kv)
	}
	cur, err := read(px + line)
	if err != nil || cur.Provider != "cloudflare" || !strings.Contains(cur.lines(), line) {
		t.Fatalf("%v %+v", err, cur)
	}
	same := EdgeClient{Mode: "proxies", CIDRs: []string{"198.51.100.0/24"}, Hops: 2}
	other := EdgeClient{Mode: "proxies", CIDRs: []string{"192.0.2.0/24"}, Hops: 1}
	direct := EdgeClient{Mode: "direct"}
	same.keepTrap(cur)
	other.keepTrap(cur)
	direct.keepTrap(cur)
	if same.Provider != "cloudflare" || other.Provider != "" || direct.Provider != "" {
		t.Errorf("kept: %q %q %q", same.Provider, other.Provider, direct.Provider)
	}
	for _, bad := range []string{line, px + "POSSESSIO_EDGE_PROVIDER=akamai\n"} {
		if _, err := read(bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// BK-CO30, ST-610: the console refuses a token or any unknown field, an unknown provider, proxies wider than /8,
// proof of origin without Cloudflare, and ranges with Cloudflare (its list comes only from the server).
func TestFrontRefuses(t *testing.T) {
	r, _ := newFrontRig(t)
	ck := r.enroll(softauthn.New("localhost", origin), "ana")
	for _, c := range []struct {
		body map[string]any
		code int
	}{
		{map[string]any{"provider": "cloudflare", "token": "x"}, 400},
		{map[string]any{"origin_proof": "log"}, 400},
		{map[string]any{"provider": "cloudflare", "hops": 9}, 400},
		{map[string]any{"provider": "akamai"}, 422},
		{map[string]any{"provider": "proxies", "proxies": []string{"0.0.0.0/4"}}, 422},
		{map[string]any{"provider": "proxies", "proxies": []string{}}, 422},
		{map[string]any{"provider": "proxies", "proxies": []string{"198.51.100.0/24"}, "origin_proof": "require"}, 422},
		{map[string]any{"provider": "none", "origin_proof": "log"}, 422},
		{map[string]any{"provider": "cloudflare", "proxies": []string{"198.51.100.0/24"}}, 422},
		{map[string]any{"provider": "cloudflare", "origin_proof": "maybe"}, 422},
	} {
		if p := r.do("POST", "/api/front/preview", c.body, ck, nil); p.code != c.code {
			t.Fatalf("%v: %d %s", c.body, p.code, p.body)
		}
	}
	if g := r.do("GET", "/api/front/preview", nil, ck, nil); g.code != 405 {
		t.Fatalf("GET preview: %d", g.code)
	}
}
