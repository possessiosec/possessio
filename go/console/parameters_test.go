// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

// BK-CO44: every value with its default and the screen that changes it; a file that cannot be read is named.
func TestParametersView(t *testing.T) {
	r := newRig(t, "")
	if res := r.do("GET", "/api/parameters", nil, nil, nil); res.code != 401 {
		t.Fatalf("no session: %d", res.code)
	}
	c := r.enroll(softauthn.New("localhost", origin), "operator")
	type view struct {
		Configured bool        `json:"configured"`
		Parameters []parameter `json:"parameters"`
		Unreadable []string    `json:"unreadable"`
	}
	get := func() (view, map[string]parameter) {
		t.Helper()
		var v view
		if res := r.do("GET", "/api/parameters", nil, c, nil); res.code != 200 || json.Unmarshal(res.body, &v) != nil {
			t.Fatalf("%d %s", res.code, res.body)
		}
		m := map[string]parameter{}
		for _, p := range v.Parameters {
			m[p.App+"/"+p.ID] = p
		}
		return v, m
	}
	r.srv.cfg.AppsFile, r.srv.cfg.GateConfig = "", ""
	if v, _ := get(); v.Configured || len(v.Parameters) != 0 {
		t.Fatalf("nothing: %+v", v)
	}
	dir := t.TempDir()
	r.srv.cfg.AppsFile, r.srv.cfg.GateConfig = filepath.Join(dir, "apps.env"), filepath.Join(dir, "gate.json")
	if v, _ := get(); len(v.Unreadable) != 2 {
		t.Fatalf("missing files: %+v", v)
	}
	put := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	app := "POSSESSIO_APPS=1\nPOSSESSIO_APP_1_NAME=shop\nPOSSESSIO_APP_1_HOST=shop.example.com\nPOSSESSIO_APP_1_UPSTREAM=http://10.0.0.1\nPOSSESSIO_APP_1_PREFIX=/\nPOSSESSIO_APP_1_MODE=enforce\n"
	put(r.srv.cfg.AppsFile, app)
	put(r.srv.cfg.GateConfig, `{"routes":[]}`)
	v, m := get()
	if len(v.Unreadable) != 0 || len(m) != 12 {
		t.Fatalf("defaults: %+v", v)
	}
	known := map[string]bool{"": true}
	for _, s := range Screens() {
		known[s.ID] = s.Available
	}
	for k, p := range m {
		if !p.Default || p.Value == "" || !known[p.Screen] {
			t.Errorf("%s: %+v", k, p)
		}
	}
	put(r.srv.cfg.AppsFile, app+"POSSESSIO_APP_1_BODY_LIMIT=524288\nPOSSESSIO_APP_1_RELAY=block\nPOSSESSIO_EDGE_CLIENT_IP=cloudflare\nPOSSESSIO_EDGE_ORIGIN_PROOF=require\n")
	put(r.srv.cfg.GateConfig, `{"routes":[],"dpop":{"maxAgeSeconds":120}}`)
	_, m = get()
	for k, want := range map[string]string{"shop/body_limit": "524288", "shop/relay": "block", "/client_ip": "cloudflare", "/origin_proof": "require", "/proof_age": "120"} {
		if p := m[k]; p.Value != want || p.Default {
			t.Errorf("%s: %+v, want %s", k, p, want)
		}
	}
	if p := m["/proof_skew"]; p.Value != "60" || !p.Default {
		t.Errorf("skew: %+v", p)
	}
	put(r.srv.cfg.AppsFile, app+"POSSESSIO_EDGE_CLIENT_IP=other\n")
	if v, m := get(); len(v.Unreadable) != 1 || v.Unreadable[0] != "apps.env" || len(m) != 2 {
		t.Fatalf("invalid apps.env: %+v", v)
	}
}
