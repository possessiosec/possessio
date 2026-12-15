// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

func learnRaw(v interface{}) json.RawMessage { b, _ := json.Marshal(v); return b }

// feedLearning puts one subject in learning 40 days before the rig's clock,
// with a scheduled job seen, a shell exec and a strong alert.
func feedLearning(r *rig) {
	l := r.store.Learn()
	t0 := r.clk.now().Add(-40 * 24 * time.Hour)
	st := learnRaw(map[string]interface{}{"host": "web01", "levels": map[string]string{"apparmor": "enabled"},
		"subjects": []map[string]interface{}{{"name": "shop", "exe": "/opt/shop/bin/shop", "uid": 108, "state": "learning"}},
		"routines": []map[string]string{{"subject": "shop", "source": "/etc/crontab", "schedule": "0 3 * * *", "command": "/opt/shop/bin/nightly"}}})
	it := func(cat, key, access, flag string) map[string]interface{} {
		return map[string]interface{}{"cat": cat, "key": key, "access": access, "source": "apparmor", "flag": flag, "count": 1}
	}
	l.Apply("web01-tracer", "learn_status", 1, true, st, t0)
	l.Apply("web01-tracer", "learn_obs", 2, false, learnRaw(map[string]interface{}{"subject": "shop", "items": []map[string]interface{}{
		it("file", "/opt/shop/conf/app.properties", "r", ""), it("exec", "/opt/shop/bin/nightly", "x", ""), it("exec", "/bin/dash", "x", "shell")}}), t0.Add(time.Hour))
	l.Apply("web01-tracer", "learn_alert", 3, false, learnRaw(map[string]interface{}{"alert": map[string]interface{}{"subject": "shop", "kind": "shell_exec", "exe": "/bin/dash"}}), t0.Add(2*time.Hour))
	// an alert whose observation page never arrived
	l.Apply("web01-tracer", "learn_alert", 4, false, learnRaw(map[string]interface{}{"alert": map[string]interface{}{"subject": "shop", "kind": "downloader_exec", "exe": "/usr/bin/wget"}}), t0.Add(3*time.Hour))
}

// raw posts a body as given, for the strict parser's cases.
func (r *rig) raw(method, path, body string, cookie *http.Cookie) resp {
	r.t.Helper()
	req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rr := httptest.NewRecorder()
	r.h.ServeHTTP(rr, req)
	return resp{code: rr.Code, body: rr.Body.Bytes(), header: rr.Header()}
}

type profileView struct {
	Result struct {
		Readiness struct {
			Ready bool `json:"ready"`
		} `json:"readiness"`
		Profile string `json:"profile"`
		SHA256  string `json:"sha256"`
	} `json:"result"`
}

// NT-143 (BK-AP19, BK-AP23, BK-AP30): the console builds the profile and the
// command; a flagged item needs an administrator's decision with a reason;
// the command refuses a profile other than the one on screen, and before
// readiness needs early with a reason, audited. It never contacts the server.
func TestNT143ProfileScreen(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "ana")
	feedLearning(r)
	q := "?" + url.Values{"tracer": {"web01-tracer"}, "name": {"shop"}}.Encode()

	var v profileView
	res := r.do("GET", "/api/profile/subject"+q, nil, c, nil)
	if res.code != 200 || json.Unmarshal(res.body, &v) != nil {
		t.Fatalf("%d %s", res.code, res.body)
	}
	if v.Result.Readiness.Ready || v.Result.SHA256 == "" {
		t.Fatalf("ready with an undecided shell: %s", res.body)
	}
	cmd := map[string]interface{}{"tracer": "web01-tracer", "name": "shop", "sha256": v.Result.SHA256}
	if res := r.do("POST", "/api/profile/command", cmd, c, nil); res.code != 409 {
		t.Fatalf("command before readiness: %d %s", res.code, res.body)
	}
	cmd["early"] = true
	if res := r.do("POST", "/api/profile/command", cmd, c, nil); res.code != 400 {
		t.Fatalf("early without a reason: %d", res.code)
	}

	dec := map[string]interface{}{"tracer": "web01-tracer", "name": "shop", "cat": "exec", "key": "/bin/dash", "include": false}
	if res := r.do("POST", "/api/profile/decide", dec, c, nil); res.code != 400 {
		t.Fatalf("decision without a reason: %d", res.code)
	}
	// strict body: duplicate members and unknown members are refused
	if res := r.do("POST", "/api/profile/decide", map[string]interface{}{"tracer": "web01-tracer", "name": "shop", "cat": "exec", "key": "/bin/dash", "reason": "x", "include": true, "admin": true}, c, nil); res.code != 400 {
		t.Fatalf("unknown member accepted: %d", res.code)
	}
	if res := r.raw("POST", "/api/profile/decide", `{"tracer":"web01-tracer","name":"shop","cat":"exec","key":"/bin/dash","include":false,"include":true,"reason":"x"}`, c); res.code != 400 {
		t.Fatalf("duplicate member accepted: %d", res.code)
	}
	if res := r.raw("POST", "/api/profile/command", `{"tracer":"web01-tracer","name":"shop","sha256":"`+v.Result.SHA256+`","early":true,"reason":"x"} {}`, c); res.code != 400 {
		t.Fatalf("data after the object accepted: %d", res.code)
	}
	dec["reason"] = "probe, not the application"
	if res := r.do("POST", "/api/profile/decide", dec, c, nil); res.code != 200 {
		t.Fatalf("decide: %d %s", res.code, res.body)
	}
	dec["key"] = "/usr/bin/wget"
	if res := r.do("POST", "/api/profile/decide", dec, c, nil); res.code != 200 {
		t.Fatalf("decide on an alert without its item: %d %s", res.code, res.body)
	}
	dec["key"] = "/bin/never-seen"
	if res := r.do("POST", "/api/profile/decide", dec, c, nil); res.code != 404 {
		t.Fatalf("decision on an unseen item: %d", res.code)
	}

	res = r.do("GET", "/api/profile/subject"+q, nil, c, nil)
	v = profileView{}
	if json.Unmarshal(res.body, &v) != nil || !v.Result.Readiness.Ready {
		t.Fatalf("not ready after the decision: %s", res.body)
	}
	if !strings.Contains(v.Result.Profile, "audit deny /bin/dash x,") {
		t.Fatalf("denied shell missing:\n%s", v.Result.Profile)
	}
	stale := map[string]interface{}{"tracer": "web01-tracer", "name": "shop", "sha256": strings.Repeat("0", 64)}
	if res := r.do("POST", "/api/profile/command", stale, c, nil); res.code != 409 {
		t.Fatalf("stale profile accepted: %d", res.code)
	}
	res = r.do("POST", "/api/profile/command", map[string]interface{}{"tracer": "web01-tracer", "name": "shop", "sha256": v.Result.SHA256}, c, nil)
	var out struct {
		Command string `json:"command"`
	}
	if res.code != 200 || json.Unmarshal(res.body, &out) != nil {
		t.Fatalf("command: %d %s", res.code, res.body)
	}
	if !strings.Contains(out.Command, "possessio-tracer") || !strings.Contains(out.Command, v.Result.SHA256) || !strings.Contains(out.Command, "rollback") {
		t.Fatalf("command: %s", out.Command)
	}
	f := r.do("GET", "/api/profile/file"+q+"&sha256="+v.Result.SHA256, nil, c, nil)
	if f.code != 200 || string(f.body) != v.Result.Profile || f.header.Get("Content-Disposition") != "attachment; filename=possessio.shop" {
		t.Fatalf("file: %d %q", f.code, f.header)
	}
	if res := r.do("GET", "/api/profile/file"+q+"&sha256=x", nil, c, nil); res.code != 409 {
		t.Fatalf("file for another hash: %d", res.code)
	}
	for _, ev := range []string{`"event":"profile_decide"`, `"event":"profile_command"`, `"event":"profile_download"`} {
		if !strings.Contains(r.log.String(), ev) {
			t.Errorf("%s not audited", ev)
		}
	}
	if err := r.srv.SaveLearn(); err != nil {
		t.Fatal(err)
	}
	r2 := newRig(t, r.dir)
	if r2.store.Learn().Get("web01-tracer", "shop") == nil {
		t.Fatal("learned state lost across a restart")
	}
}
