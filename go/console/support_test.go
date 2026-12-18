// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

// The support package: signed-in operator, POST with JSON from the console's
// origin, a zip named YYYY-MM-DD_HH-MM_Possessio_vN.N, the download in the
// audit trail with its hash, one at a time (BK-SUP01..SUP12, ST-1042, ST-1043,
// ST-1044, ST-1045).
func TestSupportBundle(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	logs := t.TempDir()
	app := filepath.Join(logs, "app.log")
	if err := os.WriteFile(app, []byte(r.clk.now().Format(time.RFC3339)+" ERROR checkout failed for ana@example.com Authorization: Bearer abcdefghijklmnop12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.SuiteVersion = "0.4.2"
	r.srv.cfg.SupportLogs = []SupportLog{{Name: "loja", Path: app}}
	r.srv.cfg.EdgeLog = filepath.Join(logs, "absent.log")

	if res := r.do("POST", "/api/support/bundle", map[string]int{"hours": 24}, nil, nil); res.code != 401 {
		t.Fatalf("without a session: %d", res.code)
	}
	if res := r.do("GET", "/api/support/bundle", nil, c, nil); res.code != 405 {
		t.Fatalf("GET: %d", res.code)
	}
	if res := r.do("POST", "/api/support/bundle", map[string]int{"hours": 24}, c, map[string]string{"Origin": "https://evil.example"}); res.code != 403 {
		t.Fatalf("foreign origin: %d", res.code)
	}
	for _, h := range []int{-1, 200, 169} {
		if res := r.do("POST", "/api/support/bundle", map[string]int{"hours": h}, c, nil); res.code != 400 {
			t.Fatalf("hours %d: %d", h, res.code)
		}
	}
	if res := r.do("POST", "/api/support/bundle", map[string]any{"hours": 6, "path": "/etc/shadow"}, c, nil); res.code != 400 {
		t.Fatalf("unknown member accepted: %d", res.code)
	}

	res := r.do("POST", "/api/support/bundle", map[string]any{"hours": 6, "tz": "America/Sao_Paulo"}, c, nil)
	if res.code != 200 || res.header.Get("Content-Type") != "application/zip" {
		t.Fatalf("%d %s %s", res.code, res.header.Get("Content-Type"), res.body)
	}
	want := "2026-11-29_15-00_Possessio_v0.4.zip" // 18:00 UTC in São Paulo
	if cd := res.header.Get("Content-Disposition"); cd != `attachment; filename="`+want+`"` {
		t.Fatal(cd)
	}
	if res.header.Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable")
	}
	zr, err := zip.NewReader(bytes.NewReader(res.body), int64(len(res.body)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	var appLog string
	for _, f := range zr.File {
		names[strings.TrimPrefix(f.Name, strings.TrimSuffix(want, ".zip")+"/")] = true
		if strings.HasSuffix(f.Name, "logs/aplicacao/loja.log") {
			rc, _ := f.Open()
			b := new(bytes.Buffer)
			_, _ = b.ReadFrom(rc)
			_ = rc.Close()
			appLog = b.String()
		}
	}
	for _, n := range []string{"LEIA-ME.md", "resumo.json", "manifest.json", "logs/aplicacao/loja.log", "auditoria/console/", "estado/sensores.json"} {
		found := names[n]
		if strings.HasSuffix(n, "/") {
			for k := range names {
				if strings.HasPrefix(k, n) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("missing %s in %v", n, names)
		}
	}
	if strings.Contains(appLog, "ana@example.com") || strings.Contains(appLog, "abcdefghijklmnop12345") || !strings.Contains(appLog, "checkout failed") {
		t.Fatalf("application log: %q", appLog)
	}
	sha := res.header.Get("X-Possessio-Package-SHA256")
	if len(sha) != 64 || !strings.Contains(r.log.String(), `"event":"support.bundle"`) || !strings.Contains(r.log.String(), "sha256="+sha) {
		t.Fatalf("not in the trail: %s", r.log.String())
	}

	// one every 30 seconds, and the refusal is in the trail too
	if res := r.do("POST", "/api/support/bundle", map[string]int{"hours": 6}, c, nil); res.code != 429 || field(t, res.body, "error") != "wait" {
		t.Fatalf("cooldown: %d %s", res.code, res.body)
	}
	if !strings.Contains(r.log.String(), `"reason":"cooldown"`) {
		t.Fatal("cooldown refusal not audited")
	}
	r.clk.add(31 * time.Second)
	if res := r.do("POST", "/api/support/bundle", map[string]int{"hours": 6}, c, nil); res.code != 200 {
		t.Fatalf("after the cooldown: %d", res.code)
	}

	// the screen shows what goes in and the last package, never content
	v := r.do("GET", "/api/support", nil, c, nil)
	var out struct {
		Files []supportFile `json:"files"`
		Short string        `json:"short_version"`
		Last  supportRecord `json:"last"`
	}
	if err := json.Unmarshal(v.body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Short != "v0.4" || out.Last.Operator != "operador" || len(out.Last.SHA256) != 64 {
		t.Fatalf("%s", v.body)
	}
	seen := map[string]supportFile{}
	for _, f := range out.Files {
		seen[f.Name] = f
	}
	if !seen["logs/aplicacao/loja.log"].Present || seen["logs/borda-recusas.log"].Present || !seen["logs/borda-recusas.log"].Configured || seen["logs/waf.log"].Configured {
		t.Fatalf("%+v", out.Files)
	}
}

// A busy console refuses a second package at the same time.
func TestSupportBusy(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	r.srv.supportBusy.Lock()
	res := r.do("POST", "/api/support/bundle", map[string]int{"hours": 1}, c, nil)
	r.srv.supportBusy.Unlock()
	if res.code != 429 || field(t, res.body, "error") != "busy" {
		t.Fatalf("%d %s", res.code, res.body)
	}
}
