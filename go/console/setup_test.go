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

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

func setupBody(ch map[string]any, front map[string]any) map[string]any {
	return map[string]any{
		"apps": []any{
			map[string]any{"name": "dvwa", "host": "portal.example.com", "scheme": "http", "internal": "10.0.0.20", "port": 8080, "prefix": "/"},
			map[string]any{"name": "api", "host": "api.example.com", "scheme": "https", "internal": "10.0.0.11", "port": 8443, "prefix": "/api"},
		},
		"front":     front,
		"challenge": ch,
	}
}

type setupOut struct {
	Changes  []string    `json:"changes"`
	Steps    []setupStep `json:"steps"`
	Warnings []string    `json:"warnings"`
}

// BK-CO31: the assistant opens for an admin until an admin marks it done.
func TestSetupPendingUntilAdminMarksDone(t *testing.T) {
	r, ck := newAppsRig(t)
	if s := r.do("GET", "/api/session", nil, ck, nil); !strings.Contains(string(s.body), `"setup_pending":true`) {
		t.Fatalf("first admin: %s", s.body)
	}
	if v := r.do("GET", "/api/setup", nil, ck, nil); v.code != 200 || !strings.Contains(string(v.body), `"done":false`) || !strings.Contains(string(v.body), `"provider":"native"`) {
		t.Fatalf("%d %s", v.code, v.body)
	}
	// an approver cannot mark it done, and is not sent to the assistant
	inv := r.do("POST", "/api/enroll/invite", map[string]string{"role": "approver"}, ck, nil)
	tok := field(t, inv.body, "link")
	tok = tok[strings.Index(tok, "#enroll=")+len("#enroll="):]
	b := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "bia"}, nil, nil)
	a := softauthn.New("localhost", origin)
	cred := a.Create(field(t, b.body, "publicKey", "challenge"))
	cred["ceremony"] = field(t, b.body, "ceremony")
	bia := r.do("POST", "/api/enroll/finish", cred, nil, nil).cookie
	if s := r.do("GET", "/api/session", nil, bia, nil); !strings.Contains(string(s.body), `"setup_pending":false`) {
		t.Fatalf("approver: %s", s.body)
	}
	if d := r.do("POST", "/api/setup/done", map[string]string{}, bia, nil); d.code != http.StatusForbidden {
		t.Fatalf("approver marked done: %d", d.code)
	}
	if d := r.do("POST", "/api/setup/done", map[string]string{}, ck, nil); d.code != 200 {
		t.Fatalf("done: %d %s", d.code, d.body)
	}
	if s := r.do("GET", "/api/session", nil, ck, nil); !strings.Contains(string(s.body), `"setup_pending":false`) {
		t.Fatalf("after done: %s", s.body)
	}
	if _, err := os.Stat(filepath.Join(r.dir, setupFile)); err != nil {
		t.Fatal(err)
	}
	if v := r.do("GET", "/api/setup", nil, ck, nil); !strings.Contains(string(v.body), `"by":"ana"`) {
		t.Fatalf("%s", v.body)
	}
}

// BK-CO31, BK-CO32, ST-429: steps in order, secret first; the challenge stays visible in apps.env.
func TestSetupPreviewTurnstileBehindCloudflare(t *testing.T) {
	r, ck := newAppsRig(t)
	body := setupBody(map[string]any{"provider": "turnstile", "when": "always", "site_key": "0x4AAAAAAABkMYinukE8nzY", "hostname": "Portal.Example.com"},
		map[string]any{"provider": "cloudflare", "origin_proof": "require", "zone": "0123456789abcdef0123456789abcdef"})
	p := r.do("POST", "/api/setup/preview", body, ck, nil)
	if p.code != 200 {
		t.Fatalf("%d %s", p.code, p.body)
	}
	var out setupOut
	if err := json.Unmarshal(p.body, &out); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range out.Steps {
		ids = append(ids, s.ID)
	}
	// the secret goes before apps.env: the gate refuses an external provider without it
	if strings.Join(ids, ",") != "challenge_secret,apps,deceive_langs,provider_list,cloudflare_token,cloudflare_origin" {
		t.Fatalf("steps %v", ids)
	}
	if out.Steps[0].Command != ChallengeWriteCommand || out.Steps[0].File != "" {
		t.Fatalf("%+v", out.Steps[0])
	}
	file := out.Steps[1].File
	for _, want := range []string{"POSSESSIO_CHALLENGE_PROVIDER=turnstile\n", "POSSESSIO_CHALLENGE_WHEN=always\n", "POSSESSIO_CHALLENGE_SITE_KEY=0x4AAAAAAABkMYinukE8nzY\n",
		"POSSESSIO_CHALLENGE_HOSTNAME=portal.example.com\n", "POSSESSIO_EDGE_CLIENT_IP=cloudflare\n", "POSSESSIO_EDGE_ORIGIN_PROOF=require\n", "UPSTREAM=http://10.0.0.20:8080\n"} {
		if !strings.Contains(file, want) {
			t.Errorf("apps.env lacks %q:\n%s", want, file)
		}
	}
	if _, err := parseApps(file); err != nil {
		t.Fatalf("prepared apps.env does not parse: %v\n%s", err, file)
	}
	if !strings.Contains(out.Steps[5].File, "portal.example.com") {
		t.Fatalf("cloudflare.env: %s", out.Steps[4].File)
	}
	if strings.Join(out.Warnings, ",") != "challenge_third_party,close_origin" {
		t.Fatalf("warnings %v", out.Warnings)
	}
	if strings.Contains(strings.ToLower(string(p.body)), "secret\":") {
		t.Fatal("a secret field in the answer")
	}
	// the applications screen keeps the challenge lines once they are in apps.env
	if err := os.WriteFile(filepath.Join(r.dir, "apps.env"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	ap := r.do("POST", "/api/apps/preview", map[string]any{"apps": body["apps"]}, ck, nil)
	if ap.code != 200 || !strings.Contains(string(ap.body), "POSSESSIO_CHALLENGE_PROVIDER=turnstile") {
		t.Fatalf("apps preview dropped the challenge: %d %s", ap.code, ap.body)
	}
}

func TestSetupPreviewNativeDirect(t *testing.T) {
	r, ck := newAppsRig(t)
	p := r.do("POST", "/api/setup/preview", setupBody(map[string]any{"provider": "native"}, map[string]any{"provider": "none"}), ck, nil)
	var out setupOut
	if p.code != 200 || json.Unmarshal(p.body, &out) != nil || len(out.Steps) != 2 || out.Steps[0].ID != "apps" || out.Steps[1].Command != DeceiveLangsCommand+"auto" {
		t.Fatalf("%d %s", p.code, p.body)
	}
	if strings.Contains(out.Steps[0].File, "CHALLENGE") || strings.Contains(out.Steps[0].File, "EDGE") {
		t.Fatalf("defaults written: %s", out.Steps[0].File)
	}
	if len(out.Warnings) != 0 {
		t.Fatalf("%v", out.Warnings)
	}
}

// ST-428, ST-429, BK-CO32: a secret or token member is refused; bad challenge settings are refused.
func TestSetupPreviewRefusals(t *testing.T) {
	r, ck := newAppsRig(t)
	front := map[string]any{"provider": "none"}
	for name, ch := range map[string]map[string]any{
		"recaptcha without action": {"provider": "recaptcha-v3", "site_key": "6LcAAAAAAAAAAAAAAAAAAAAAAA"},
		"turnstile without key":    {"provider": "turnstile"},
		"native with key":          {"provider": "native", "site_key": "0x4AAAAAAABkMYinukE8nzY"},
		"bad when":                 {"provider": "native", "when": "sometimes"},
		"unknown provider":         {"provider": "hcaptcha", "site_key": "0x4AAAAAAABkMYinukE8nzY"},
		"key with markup":          {"provider": "turnstile", "site_key": "<script>alert(1)</script>"},
	} {
		if p := r.do("POST", "/api/setup/preview", setupBody(ch, front), ck, nil); p.code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", name, p.code, p.body)
		}
	}
	if p := r.do("POST", "/api/setup/preview", setupBody(map[string]any{"provider": "native"}, map[string]any{"provider": "proxies"}), ck, nil); p.code != http.StatusUnprocessableEntity {
		t.Errorf("proxies without ranges: %d", p.code)
	}
	raw := func(body string) int {
		req := httptest.NewRequest("POST", origin+"/api/setup/preview", strings.NewReader(body))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(ck)
		rr := httptest.NewRecorder()
		r.h.ServeHTTP(rr, req)
		return rr.Code
	}
	app := `{"name":"dvwa","host":"dvwa.example.com","scheme":"http","internal":"10.0.0.10","port":80,"prefix":"/"}`
	for name, body := range map[string]string{
		"secret in challenge": `{"apps":[` + app + `],"front":{"provider":"none"},"challenge":{"provider":"turnstile","site_key":"0x4AAAAAAABkMYinukE8nzY","secret":"0x4AAAAAAAsegredo"}}`,
		"token in front":      `{"apps":[` + app + `],"front":{"provider":"cloudflare","token":"abc"},"challenge":{"provider":"native"}}`,
		"duplicate provider":  `{"apps":[` + app + `],"front":{"provider":"none"},"challenge":{"provider":"native","provider":"turnstile"}}`,
		"unknown root":        `{"apps":[` + app + `],"front":{"provider":"none"},"challenge":{"provider":"native"},"apply":true}`,
		"missing challenge":   `{"apps":[` + app + `],"front":{"provider":"none"}}`,
		"number as site key":  `{"apps":[` + app + `],"front":{"provider":"none"},"challenge":{"provider":"turnstile","site_key":12345678901}}`,
	} {
		if c := raw(body); c != http.StatusBadRequest {
			t.Errorf("%s: %d", name, c)
		}
	}
}

func TestParseAppsChallengeKeys(t *testing.T) {
	ok := appsEnv + "POSSESSIO_CHALLENGE_PROVIDER=recaptcha-v3\nPOSSESSIO_CHALLENGE_SITE_KEY=6LcAAAAAAAAAAAAAAAAAAAAAAA\nPOSSESSIO_CHALLENGE_ACTION=login\n"
	if _, err := parseApps(ok); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"secret key in file":   appsEnv + "POSSESSIO_CHALLENGE_SECRET=x\n",
		"action on turnstile":  appsEnv + "POSSESSIO_CHALLENGE_PROVIDER=turnstile\nPOSSESSIO_CHALLENGE_SITE_KEY=0x4AAAAAAABkMYinukE8nzY\nPOSSESSIO_CHALLENGE_ACTION=login\n",
		"key without provider": appsEnv + "POSSESSIO_CHALLENGE_SITE_KEY=0x4AAAAAAABkMYinukE8nzY\n",
	} {
		if _, err := parseApps(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// BK-CO31: /api/setup/done takes {} and nothing else, read strictly.
func TestSetupDoneStrictBody(t *testing.T) {
	r, ck := newAppsRig(t)
	for _, body := range []string{`{"done":true}`, `{} {}`, `[]`, ``} {
		req := httptest.NewRequest("POST", origin+"/api/setup/done", strings.NewReader(body))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(ck)
		rr := httptest.NewRecorder()
		r.h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", body, rr.Code)
		}
	}
	if d := r.do("POST", "/api/setup/done", map[string]string{}, ck, nil); d.code != 200 {
		t.Fatalf("{}: %d", d.code)
	}
}

// BK-Z89, BK-CO31: the deceive languages are asked as in the installer and written by apps.sh deceive-langs.
func TestSetupDeceiveLangs(t *testing.T) {
	r, ck := newAppsRig(t)
	body := setupBody(map[string]any{"provider": "native"}, map[string]any{"provider": "none"})
	body["deceive_langs"] = []any{"es", "pt", "ja"}
	p := r.do("POST", "/api/setup/preview", body, ck, nil)
	var out setupOut
	if p.code != 200 || json.Unmarshal(p.body, &out) != nil || out.Steps[1].Command != DeceiveLangsCommand+"pt,es,ja" {
		t.Fatalf("%d %s", p.code, p.body)
	}
	body["deceive_langs"] = []any{}
	if p := r.do("POST", "/api/setup/preview", body, ck, nil); !strings.Contains(string(p.body), "deceive-langs auto") {
		t.Fatalf("none marked is auto: %s", p.body)
	}
	for name, v := range map[string]any{"unknown": []any{"xx"}, "repeated": []any{"pt", "pt"}, "upper": []any{"PT"}, "not a list": "pt,es",
		"injection": []any{"pt; rm -rf /"}, "auto inside": []any{"auto"}} {
		body["deceive_langs"] = v
		if p := r.do("POST", "/api/setup/preview", body, ck, nil); p.code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, p.code)
		}
	}
}
