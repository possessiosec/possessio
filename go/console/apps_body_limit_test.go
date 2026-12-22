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

	"possessiosec.com/possessio/go/bodylimit"
)

// BK-UL01: POSSESSIO_APP_n_BODY_LIMIT is read, kept through a round trip and written only when it is not the default.
func TestAppsBodyLimitParseAndRender(t *testing.T) {
	apps, err := parseApps(appsEnv + "POSSESSIO_APP_2_BODY_LIMIT=262144\n")
	if err != nil || apps[1].BodyLimit != 262144 || apps[0].BodyLimit != 0 {
		t.Fatalf("%v %+v", err, apps)
	}
	text := renderApps(apps)
	if !strings.Contains(text, "POSSESSIO_APP_2_BODY_LIMIT=262144\n") || strings.Contains(text, "POSSESSIO_APP_1_BODY_LIMIT") {
		t.Fatalf("render:\n%s", text)
	}
	again, err := parseApps(text)
	if err != nil || again[1] != apps[1] {
		t.Fatalf("round trip: %v %+v", err, again)
	}
	apps[1].BodyLimit = bodylimit.Default
	if strings.Contains(renderApps(apps), "BODY_LIMIT") {
		t.Fatal("the default is written")
	}
}

// BK-UL02: a value out of 1024..1048576 or not plain decimal is refused when the file is read.
func TestAppsBodyLimitParseRefuses(t *testing.T) {
	for _, v := range []string{"1023", "1048577", "0", "065536", "64k", "-1", "1e6", "99999999"} {
		if _, err := parseApps(appsEnv + "POSSESSIO_APP_2_BODY_LIMIT=" + v + "\n"); err == nil || err.Error() != "apps: api body_limit" && err.Error() != "apps: file value" {
			t.Errorf("BODY_LIMIT=%s: %v", v, err)
		}
	}
}

type previewOut struct {
	Changes []string `json:"changes"`
	File    string   `json:"file"`
	Limits  Limits   `json:"limits"`
}

func preview(t *testing.T, r *rig, ck *http.Cookie, list []map[string]any) (int, previewOut, string) {
	t.Helper()
	p := r.do("POST", "/api/apps/preview", map[string]any{"apps": list}, ck, nil)
	var out previewOut
	if p.code == 200 {
		if err := json.Unmarshal(p.body, &out); err != nil {
			t.Fatal(err)
		}
	}
	return p.code, out, string(p.body)
}

func limitList() []map[string]any {
	return []map[string]any{
		{"name": "dvwa", "host": "dvwa.example.com", "scheme": "http", "internal": "10.0.0.10", "port": 80, "prefix": "/"},
		{"name": "api", "host": "api.example.com", "scheme": "https", "internal": "10.0.0.11", "port": 8443, "prefix": "/api"},
	}
}

// BK-UL01, BK-UL07: the screen sets an application's limit; the file carries it, the change list and the audit trail
// name it (old -> new), and the preview shows the cost: the WAF's time for text and binary bodies at the limit, the
// gate's budget, and the edge-wide effect (largest limit, HTTP/2 streams per connection).
func TestAppsPreviewBodyLimit(t *testing.T) {
	r, ck := newAppsRig(t)
	list := limitList()
	list[1]["body_limit"] = 262144
	code, out, body := preview(t, r, ck, list)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if !strings.Contains(out.File, "POSSESSIO_APP_2_BODY_LIMIT=262144\n") || strings.Contains(out.File, "POSSESSIO_APP_1_BODY_LIMIT") {
		t.Fatalf("file:\n%s", out.File)
	}
	if !strings.Contains(strings.Join(out.Changes, "|"), "change api body_limit: 65536 -> 262144") {
		t.Fatalf("changes %q", out.Changes)
	}
	log := r.srv.cfg.Log.(*strings.Builder).String()
	if !strings.Contains(log, `"event":"apps_body_limit"`) || !strings.Contains(log, `"reason":"api 65536 -\u003e 262144"`) {
		t.Fatalf("audit:\n%s", log)
	}
	l := out.Limits
	if l.Largest != 262144 || l.H2Streams != 32 || l.Max != bodylimit.Max || l.Min != bodylimit.Min || l.WAFTextMax != bodylimit.WAFTextBudget || len(l.Apps) != 2 {
		t.Fatalf("limits %+v", l)
	}
	api := l.Apps[1]
	if api.Name != "api" || api.Cost.Limit != 262144 || api.Cost.GateBudget != 1 || !api.Cost.TextOverWAF || api.Cost.BinaryOverWAF ||
		strings.Join(api.Warnings, ",") != "text_over_waf,above_default" {
		t.Fatalf("api %+v", api)
	}
	if strings.Join(l.Apps[0].Warnings, ",") != "text_over_waf" || l.Apps[0].Cost.Limit != bodylimit.Default {
		t.Fatalf("dvwa %+v", l.Apps[0])
	}
}

// The screen's edit keeps a limit it did not send, and 0 or 65536 puts the application back on the default.
func TestAppsPreviewBodyLimitKeptAndCleared(t *testing.T) {
	r, ck := newAppsRig(t)
	if err := os.WriteFile(filepath.Join(r.dir, "apps.env"), []byte(appsEnv+"POSSESSIO_APP_2_BODY_LIMIT=8192\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := preview(t, r, ck, limitList()); !strings.Contains(out.File, "POSSESSIO_APP_2_BODY_LIMIT=8192\n") {
		t.Fatalf("kept:\n%s", out.File)
	}
	for _, v := range []int{0, bodylimit.Default} {
		list := limitList()
		list[1]["body_limit"] = v
		_, out, _ := preview(t, r, ck, list)
		if strings.Contains(out.File, "BODY_LIMIT") || !strings.Contains(strings.Join(out.Changes, "|"), "change api body_limit: 8192 -> 65536") {
			t.Fatalf("body_limit %d: %q\n%s", v, out.Changes, out.File)
		}
	}
}

// BK-UL02: out of range is 422 "apps: <app> body_limit" (the screen shows the range); a value that is not an integer
// is a 400, as any wrong type in the strict body.
func TestAppsPreviewBodyLimitRefused(t *testing.T) {
	r, ck := newAppsRig(t)
	for _, v := range []any{1023, bodylimit.Max + 1, 16 << 20, 99_999_999} {
		list := limitList()
		list[1]["body_limit"] = v
		if code, _, body := preview(t, r, ck, list); code != http.StatusUnprocessableEntity || !strings.Contains(body, "apps: api body_limit") {
			t.Errorf("body_limit %v: %d %s", v, code, body)
		}
	}
	for _, v := range []any{"262144", 262144.5, -1, true, 100_000_000} {
		list := limitList()
		list[1]["body_limit"] = v
		if code, _, body := preview(t, r, ck, list); code != http.StatusBadRequest {
			t.Errorf("body_limit %v: %d %s", v, code, body)
		}
	}
	if strings.Contains(r.srv.cfg.Log.(*strings.Builder).String(), "apps_body_limit") {
		t.Fatal("a refused limit was audited as a change")
	}
}
