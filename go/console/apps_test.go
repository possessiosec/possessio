// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/collectorlog"
	"possessiosec.com/possessio/go/console/internal/softauthn"
)

const appsEnv = `# written by the installer
POSSESSIO_APPS=2
POSSESSIO_APP_1_NAME=dvwa
POSSESSIO_APP_1_HOST=dvwa.example.com
POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10
POSSESSIO_APP_1_PREFIX=/
POSSESSIO_APP_1_MODE=monitor
POSSESSIO_APP_1_OWNER=sec@example.com
POSSESSIO_APP_1_SET_AT=2026-11-29T00:00:00Z
POSSESSIO_APP_1_EXPIRES=2026-12-13T00:00:00Z
POSSESSIO_APP_2_NAME=api
POSSESSIO_APP_2_HOST=api.example.com
POSSESSIO_APP_2_UPSTREAM=https://10.0.0.11:8443
POSSESSIO_APP_2_PREFIX=/api
POSSESSIO_APP_2_MODE=enforce
POSSESSIO_APP_2_PLATFORM=iis-aspnet
`

func TestParseAppsAndRender(t *testing.T) {
	apps, err := parseApps(appsEnv)
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 2 || apps[0].Internal != "10.0.0.10" || apps[0].Port != 80 || apps[1].Scheme != "https" || apps[1].Port != 8443 ||
		apps[0].Platform != "" || apps[1].Platform != "iis-aspnet" {
		t.Fatalf("%+v", apps)
	}
	again, err := parseApps(renderApps(apps))
	if err != nil || len(again) != 2 || again[1] != apps[1] || again[0] != apps[0] {
		t.Fatalf("round trip: %v %+v", err, again)
	}
}

func TestParseAppsRefuses(t *testing.T) {
	cases := map[string]string{
		"unknown key":                 appsEnv + "POSSESSIO_TLS_KEY=/root/k\n",
		"shell in value":              strings.Replace(appsEnv, "dvwa.example.com", "dvwa.example.com$(id)", 1),
		"port 0":                      strings.Replace(appsEnv, ":8443", ":0", 1),
		"port too big":                strings.Replace(appsEnv, ":8443", ":70000", 1),
		"repeated path":               strings.Replace(strings.Replace(appsEnv, "PREFIX=/api", "PREFIX=/", 1), "APP_2_HOST=api.example.com", "APP_2_HOST=dvwa.example.com", 1),
		"repeated name":               strings.Replace(appsEnv, "APP_2_NAME=api", "APP_2_NAME=dvwa", 1),
		"monitor no owner":            strings.Replace(appsEnv, "POSSESSIO_APP_1_OWNER=sec@example.com\n", "", 1),
		"deadline 45 days":            strings.Replace(appsEnv, "2026-12-13", "2027-01-13", 1),
		"mode unknown":                strings.Replace(appsEnv, "MODE=enforce", "MODE=block", 1),
		"no count":                    strings.Replace(appsEnv, "POSSESSIO_APPS=2\n", "", 1),
		"upstream with path":          strings.Replace(appsEnv, "http://10.0.0.10", "http://10.0.0.10/x", 1),
		"platform unknown":            strings.Replace(appsEnv, "PLATFORM=iis-aspnet", "PLATFORM=iis", 1),
		"backend host wildcard":       appsEnv + "POSSESSIO_APP_2_BACKEND_HOST=*.example.com\n",
		"backend host star":           appsEnv + "POSSESSIO_APP_2_BACKEND_HOST=*\n",
		"backend host port 0":         appsEnv + "POSSESSIO_APP_2_BACKEND_HOST=api.internal:0\n",
		"backend host port too big":   appsEnv + "POSSESSIO_APP_2_BACKEND_HOST=api.internal:65536\n",
		"backend host port zero lead": appsEnv + "POSSESSIO_APP_2_BACKEND_HOST=api.internal:08080\n",
		"backend host empty port":     appsEnv + "POSSESSIO_APP_2_BACKEND_HOST=api.internal:\n",
		"backend host path":           appsEnv + "POSSESSIO_APP_2_BACKEND_HOST=api.internal/x\n",
	}
	for name, text := range cases {
		if _, err := parseApps(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func newAppsRig(t *testing.T) (*rig, *http.Cookie) {
	t.Helper()
	dir := t.TempDir()
	f := filepath.Join(dir, "apps.env")
	if err := os.WriteFile(f, []byte(appsEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	gate := filepath.Join(dir, "gate.json")
	gc := `{"routes":[{"id":"dvwa","match":"/**","require":"dpop","mode":"monitor","owner":"sec@example.com","setAt":"2026-11-29T00:00:00Z","expiresAt":"2026-12-13T00:00:00Z"},{"id":"api","match":"/api/**","require":"dpop"}]}`
	if err := os.WriteFile(gate, []byte(gc), 0o600); err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	st := collectorlog.NewStore()
	srv, err := New(Config{Origin: origin, StateDir: dir, Store: st, Source: collectorlog.NewTailer(filepath.Join(dir, "none.jsonl"), st),
		Heartbeat: time.Minute, Now: clk.now, Log: &strings.Builder{}, AppsFile: f, GateConfig: gate})
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, srv: srv, h: srv.Handler(), clk: clk, store: st, dir: dir}
	return r, r.enroll(softauthn.New("localhost", origin), "ana")
}

// ST-427: the console only prepares the file and shows the difference; an admin applies it with sudo.
func TestAppsViewAndPreview(t *testing.T) {
	r, ck := newAppsRig(t)
	v := r.do("GET", "/api/apps", nil, ck, nil)
	if v.code != 200 || !strings.Contains(string(v.body), `"in_force":"monitor"`) || !strings.Contains(string(v.body), `"in_force":"enforce"`) {
		t.Fatalf("%d %s", v.code, v.body)
	}
	list := []map[string]any{
		{"name": "dvwa", "host": "dvwa.example.com", "scheme": "http", "internal": "10.0.0.20", "port": 8080, "prefix": "/"},
		{"name": "crm", "host": "crm.example.com", "scheme": "https", "internal": "crm.internal", "port": 443, "prefix": "/crm", "owner": "ops@example.com", "days": 7},
	}
	p := r.do("POST", "/api/apps/preview", map[string]any{"apps": list}, ck, nil)
	if p.code != 200 {
		t.Fatalf("%d %s", p.code, p.body)
	}
	var out struct {
		Changes []string `json:"changes"`
		File    string   `json:"file"`
		Command string   `json:"command"`
	}
	if err := json.Unmarshal(p.body, &out); err != nil {
		t.Fatal(err)
	}
	want := []string{"change dvwa internal: http://10.0.0.10:80 -> http://10.0.0.20:8080", "add crm", "remove api"}
	if strings.Join(out.Changes, "|") != strings.Join(want, "|") {
		t.Fatalf("changes %q", out.Changes)
	}
	apps, err := parseApps(out.File)
	if err != nil {
		t.Fatalf("prepared file does not parse: %v\n%s", err, out.File)
	}
	// the existing app keeps its mode and deadline; the new one starts in monitor for 7 days
	if apps[0].Mode != "monitor" || apps[0].Expires != "2026-12-13T00:00:00Z" || apps[1].Mode != "monitor" || apps[1].Expires != "2026-12-08T12:00:00Z" || apps[1].Owner != "ops@example.com" {
		t.Fatalf("%+v", apps)
	}
	if out.Command != AppsCommand || !strings.Contains(out.File, "UPSTREAM=https://crm.internal\n") {
		t.Fatalf("%s %s", out.Command, out.File)
	}
	// the console never writes the file
	if b, _ := os.ReadFile(filepath.Join(r.dir, "apps.env")); string(b) != appsEnv {
		t.Fatal("apps.env changed")
	}
}

// The platform (BK-WAF47) is kept for an application the screen sends without it, set or cleared when sent, and
// checked like apps.sh does.
func TestAppsPreviewPlatform(t *testing.T) {
	r, ck := newAppsRig(t)
	list := []map[string]any{
		{"name": "dvwa", "host": "dvwa.example.com", "scheme": "http", "internal": "10.0.0.10", "port": 80, "prefix": "/", "platform": "iis-aspnet"},
		{"name": "api", "host": "api.example.com", "scheme": "https", "internal": "10.0.0.11", "port": 8443, "prefix": "/api"},
		{"name": "crm", "host": "crm.example.com", "scheme": "https", "internal": "crm.internal", "port": 443, "prefix": "/crm", "owner": "ops@example.com", "platform": ""},
	}
	p := r.do("POST", "/api/apps/preview", map[string]any{"apps": list}, ck, nil)
	if p.code != 200 {
		t.Fatalf("%d %s", p.code, p.body)
	}
	var out struct {
		Changes []string `json:"changes"`
		File    string   `json:"file"`
	}
	if err := json.Unmarshal(p.body, &out); err != nil {
		t.Fatal(err)
	}
	apps, err := parseApps(out.File)
	if err != nil {
		t.Fatal(err)
	}
	if apps[0].Platform != "iis-aspnet" || apps[1].Platform != "iis-aspnet" || apps[2].Platform != "" {
		t.Fatalf("platforms: %+v", apps)
	}
	if !strings.Contains(strings.Join(out.Changes, "|"), "change dvwa platform:  -> iis-aspnet") {
		t.Fatalf("changes %q", out.Changes)
	}
	list[0]["platform"] = "php" // BK-WAF51
	if p := r.do("POST", "/api/apps/preview", map[string]any{"apps": list}, ck, nil); p.code != 200 || !strings.Contains(string(p.body), "PLATFORM=php") {
		t.Fatalf("php platform: %d %s", p.code, p.body)
	}
	list[0]["platform"] = "iis"
	if p := r.do("POST", "/api/apps/preview", map[string]any{"apps": list}, ck, nil); p.code != 422 {
		t.Fatalf("unknown platform: %d %s", p.code, p.body)
	}
}

func TestAppsPreviewRefusals(t *testing.T) {
	r, ck := newAppsRig(t)
	base := func() map[string]any {
		return map[string]any{"name": "new", "host": "new.example.com", "scheme": "http", "internal": "10.0.0.30", "port": 80, "prefix": "/new", "owner": "o@example.com"}
	}
	keep := map[string]any{"name": "dvwa", "host": "dvwa.example.com", "scheme": "http", "internal": "10.0.0.10", "port": 80, "prefix": "/"}
	for name, tweak := range map[string]func(m map[string]any){
		"no owner":   func(m map[string]any) { delete(m, "owner") },
		"bad port":   func(m map[string]any) { m["port"] = 0 },
		"same path":  func(m map[string]any) { m["prefix"], m["host"] = "/", "dvwa.example.com" },
		"bad scheme": func(m map[string]any) { m["scheme"] = "ftp" },
		"bad host":   func(m map[string]any) { m["host"] = "a b" },
		"newline":    func(m map[string]any) { m["internal"] = "10.0.0.1\nPOSSESSIO_APPS=9" },
		"days 31":    func(m map[string]any) { m["days"] = 31 },
		"upper name": func(m map[string]any) { m["name"] = "New" },
	} {
		m := base()
		tweak(m)
		if p := r.do("POST", "/api/apps/preview", map[string]any{"apps": []any{keep, m}}, ck, nil); p.code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", name, p.code, p.body)
		}
	}
	if p := r.do("POST", "/api/apps/preview", map[string]any{"apps": []any{}}, ck, nil); p.code != http.StatusUnprocessableEntity {
		t.Errorf("empty list: %d", p.code)
	}
	if p := r.do("GET", "/api/apps", nil, nil, nil); p.code != http.StatusUnauthorized {
		t.Errorf("no session: %d", p.code)
	}
}

// The preview body is read strictly: duplicate member, unknown field, wrong type or missing field is a 400.
func TestAppsPreviewStrictBody(t *testing.T) {
	r, ck := newAppsRig(t)
	item := `{"name":"dvwa","host":"dvwa.example.com","scheme":"http","internal":"10.0.0.10","port":80,"prefix":"/"}`
	raw := func(body string) int {
		req := httptest.NewRequest("POST", origin+"/api/apps/preview", strings.NewReader(body))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(ck)
		rr := httptest.NewRecorder()
		r.h.ServeHTTP(rr, req)
		return rr.Code
	}
	if c := raw(`{"apps":[` + item + `]}`); c != http.StatusOK {
		t.Fatalf("valid body: %d", c)
	}
	for name, body := range map[string]string{
		"duplicate member in item": `{"apps":[{"name":"dvwa","name":"evil","host":"dvwa.example.com","scheme":"http","internal":"10.0.0.10","port":80,"prefix":"/"}]}`,
		"duplicate apps":           `{"apps":[],"apps":[` + item + `]}`,
		"unknown field in item":    `{"apps":[{"name":"dvwa","host":"dvwa.example.com","scheme":"http","internal":"10.0.0.10","port":80,"prefix":"/","mode":"off"}]}`,
		"unknown root field":       `{"apps":[` + item + `],"apply":true}`,
		"port as string":           `{"apps":[{"name":"dvwa","host":"dvwa.example.com","scheme":"http","internal":"10.0.0.10","port":"80","prefix":"/"}]}`,
		"port fraction":            `{"apps":[{"name":"dvwa","host":"dvwa.example.com","scheme":"http","internal":"10.0.0.10","port":80.5,"prefix":"/"}]}`,
		"missing port":             `{"apps":[{"name":"dvwa","host":"dvwa.example.com","scheme":"http","internal":"10.0.0.10","prefix":"/"}]}`,
		"trailing data":            `{"apps":[` + item + `]} {}`,
	} {
		if c := raw(body); c != http.StatusBadRequest {
			t.Errorf("%s: %d", name, c)
		}
	}
}

// BK-WAF50: POSSESSIO_APP_n_BACKEND_HOST is read, written back and kept when the screen edits the application.
func TestAppsBackendHostKept(t *testing.T) {
	text := appsEnv + "POSSESSIO_APP_2_BACKEND_HOST=api.internal:8080\n"
	apps, err := parseApps(text)
	if err != nil || apps[1].BackendHost != "api.internal:8080" || apps[0].BackendHost != "" {
		t.Fatalf("%v %+v", err, apps)
	}
	again, err := parseApps(renderApps(apps))
	if err != nil || again[1] != apps[1] {
		t.Fatalf("round trip: %v %+v", err, again)
	}
	r, ck := newAppsRig(t)
	if err := os.WriteFile(filepath.Join(r.dir, "apps.env"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	list := []map[string]any{
		{"name": "dvwa", "host": "dvwa.example.com", "scheme": "http", "internal": "10.0.0.10", "port": 80, "prefix": "/"},
		{"name": "api", "host": "api.example.com", "scheme": "https", "internal": "10.0.0.12", "port": 8443, "prefix": "/api"},
	}
	p := r.do("POST", "/api/apps/preview", map[string]any{"apps": list}, ck, nil)
	if p.code != 200 {
		t.Fatalf("%d %s", p.code, p.body)
	}
	var out struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal(p.body, &out); err != nil {
		t.Fatal(err)
	}
	next, err := parseApps(out.File)
	if err != nil || next[1].BackendHost != "api.internal:8080" || next[1].Internal != "10.0.0.12" {
		t.Fatalf("%v %+v", err, next)
	}
}

// BK-WAF72, BK-WAF73: POSSESSIO_APP_n_EXTRA_METHODS is read, written back and kept when the screen edits the application;
// what apps.sh refuses is refused.
func TestAppsExtraMethodsKept(t *testing.T) {
	text := appsEnv + "POSSESSIO_APP_2_EXTRA_METHODS=PUT,DELETE\n"
	apps, err := parseApps(text)
	if err != nil || apps[1].ExtraMethods != "PUT,DELETE" || apps[0].ExtraMethods != "" {
		t.Fatalf("%v %+v", err, apps)
	}
	again, err := parseApps(renderApps(apps))
	if err != nil || again[1] != apps[1] {
		t.Fatalf("round trip: %v %+v", err, again)
	}
	r, ck := newAppsRig(t)
	if err := os.WriteFile(filepath.Join(r.dir, "apps.env"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, body := preview(t, r, ck, limitList())
	if !strings.Contains(out.File, "POSSESSIO_APP_2_EXTRA_METHODS=PUT,DELETE\n") || strings.Contains(out.File, "POSSESSIO_APP_1_EXTRA_METHODS") {
		t.Fatalf("an edit on the screen lost the methods: %s", body)
	}
	for _, bad := range []string{"put", "PUT,", "PUT,PUT", "TRACE", "GET"} {
		if _, err := parseApps(appsEnv + "POSSESSIO_APP_2_EXTRA_METHODS=" + bad + "\n"); err == nil || err.Error() != "apps: api extra_methods" {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
