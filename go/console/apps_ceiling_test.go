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

	"possessiosec.com/possessio/go/applimit"
)

// longAppsEnv is apps.env with n applications and every optional key, with long names: the largest file the ceiling
// allows in practice (BK-CD92). Index i goes to name and host, so the order can be checked.
func longAppsEnv(n int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "POSSESSIO_APPS=%d\n", n)
	pad := strings.Repeat("x", 60)
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_NAME=app%03d-%s\n", i, i, strings.Repeat("n", 24))
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_HOST=app%03d.%s.example.com\n", i, i, pad)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_UPSTREAM=https://app%03d.%s.internal:8443\n", i, i, pad)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_PREFIX=/\n", i)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_MODE=monitor\n", i)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_OWNER=security-operations@example.com\n", i)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_SET_AT=2026-11-29T00:00:00Z\n", i)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_EXPIRES=2026-12-13T00:00:00Z\n", i)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_PLATFORM=iis-aspnet\n", i)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_BACKEND_HOST=backend%03d.%s.internal:8443\n", i, i, pad)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_RELAY=observe\n", i)
		fmt.Fprintf(&b, "POSSESSIO_APP_%d_BODY_LIMIT=262144\n", i)
	}
	return b.String()
}

// BK-CD92: 10, 99 and 128 applications read, in file order (APP_2 before APP_10, APP_99 before APP_100), and render
// back to the same file; the largest of them passes the old 64 KiB read cap and stays under the new one.
func TestAppsCeilingParse(t *testing.T) {
	if applimit.Max != 128 {
		t.Fatalf("ceiling %d", applimit.Max)
	}
	for _, n := range []int{10, 99, 128} {
		text := longAppsEnv(n)
		apps, err := parseApps(text)
		if err != nil || len(apps) != n {
			t.Fatalf("%d applications: %v (%d)", n, err, len(apps))
		}
		for i, a := range apps {
			if !strings.HasPrefix(a.Name, fmt.Sprintf("app%03d-", i+1)) {
				t.Fatalf("%d applications: position %d is %s", n, i+1, a.Name)
			}
		}
		again, err := parseApps(renderApps(apps))
		if err != nil || len(again) != n || again[n-1] != apps[n-1] || again[9] != apps[9] {
			t.Fatalf("%d applications: round trip %v", n, err)
		}
		if n == 128 && (len(text) <= 64<<10 || len(text) > appsFileMax) {
			t.Fatalf("128 applications in %d bytes: the test file must pass 64 KiB and fit %d", len(text), appsFileMax)
		}
	}
}

// BK-CD92: 129 applications, a key above the ceiling or an index with a leading zero are refused when the file is read.
func TestAppsCeilingRefuses(t *testing.T) {
	text := longAppsEnv(128)
	for name, bad := range map[string]string{
		"129 applications":   longAppsEnv(129),
		"count 129":          strings.Replace(text, "POSSESSIO_APPS=128\n", "POSSESSIO_APPS=129\n", 1),
		"count 0":            strings.Replace(text, "POSSESSIO_APPS=128\n", "POSSESSIO_APPS=0\n", 1),
		"key 129":            text + "POSSESSIO_APP_129_NAME=extra\n",
		"key 1000":           text + "POSSESSIO_APP_1000_NAME=extra\n",
		"leading zero":       text + "POSSESSIO_APP_010_NAME=extra\n",
		"index 0":            text + "POSSESSIO_APP_0_NAME=extra\n",
		"count leading zero": strings.Replace(text, "POSSESSIO_APPS=128\n", "POSSESSIO_APPS=0128\n", 1),
	} {
		if _, err := parseApps(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := readAppsKV(text + "POSSESSIO_APP_129_HOST=x.example.com\n"); err == nil {
		t.Error("readAppsKV: key 129 accepted")
	}
}

// BK-CD92: the screen gets the ceiling; a preview of 128 applications (a body past the general 16 KiB limit) is
// prepared; 129 is refused; a current apps.env of 128 applications past 64 KiB is read.
func TestAppsCeilingPreview(t *testing.T) {
	r, ck := newAppsRig(t)
	var view struct {
		Max int `json:"max_apps"`
	}
	v := r.do("GET", "/api/apps", nil, ck, nil)
	if err := json.Unmarshal(v.body, &view); err != nil || view.Max != 128 {
		t.Fatalf("max_apps: %d %s", v.code, v.body)
	}
	mk := func(n int) []map[string]any {
		var list []map[string]any
		for i := 1; i <= n; i++ {
			list = append(list, map[string]any{"name": fmt.Sprintf("app%03d-%s", i, strings.Repeat("n", 24)),
				"host": fmt.Sprintf("app%03d.%s.example.com", i, strings.Repeat("x", 60)), "scheme": "https",
				"internal": fmt.Sprintf("app%03d.%s.internal", i, strings.Repeat("x", 60)), "port": 8443, "prefix": "/",
				"owner": "security-operations@example.com", "days": 14, "platform": "iis-aspnet", "body_limit": 262144})
		}
		return list
	}
	body, _ := json.Marshal(map[string]any{"apps": mk(128)})
	if len(body) <= maxBody || len(body) > maxAppsBody {
		t.Fatalf("test body of %d bytes must pass %d and fit %d", len(body), maxBody, maxAppsBody)
	}
	p := r.do("POST", "/api/apps/preview", map[string]any{"apps": mk(128)}, ck, nil)
	if p.code != 200 {
		t.Fatalf("128 applications: %d %s", p.code, p.body)
	}
	var out struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal(p.body, &out); err != nil {
		t.Fatal(err)
	}
	if apps, err := parseApps(out.File); err != nil || len(apps) != 128 || !strings.Contains(out.File, "POSSESSIO_APP_128_NAME=app128-") {
		t.Fatalf("prepared file: %v", err)
	}
	if p := r.do("POST", "/api/apps/preview", map[string]any{"apps": mk(129)}, ck, nil); p.code != http.StatusBadRequest {
		t.Fatalf("129 applications: %d %s", p.code, p.body)
	}
	if err := os.WriteFile(filepath.Join(r.dir, "apps.env"), []byte(longAppsEnv(128)), 0o600); err != nil {
		t.Fatal(err)
	}
	v = r.do("GET", "/api/apps", nil, ck, nil)
	var cur struct {
		Apps []App `json:"apps"`
	}
	if err := json.Unmarshal(v.body, &cur); err != nil || len(cur.Apps) != 128 {
		t.Fatalf("current file of 128 applications: %d %s", v.code, v.body[:min(len(v.body), 200)])
	}
}
