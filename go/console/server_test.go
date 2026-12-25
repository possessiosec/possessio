// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/collectorlog"
	"possessiosec.com/possessio/go/console/internal/softauthn"
	"possessiosec.com/possessio/go/console/traffic"
)

const origin = "http://localhost:9440"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type rig struct {
	t     *testing.T
	srv   *Server
	h     http.Handler
	clk   *clock
	store *collectorlog.Store
	dir   string
	log   *bytes.Buffer
}

func newRig(t *testing.T, dir string) *rig {
	t.Helper()
	return newRigAt(t, dir, time.Date(2026, 11, 29, 18, 0, 0, 0, time.UTC))
}

func newRigAt(t *testing.T, dir string, at time.Time) *rig {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	clk := &clock{t: at}
	st := collectorlog.NewStore()
	log := &bytes.Buffer{}
	srv, err := New(Config{Origin: origin, StateDir: dir, Store: st, Source: collectorlog.NewTailer(filepath.Join(dir, "none.jsonl"), st),
		Heartbeat: time.Minute, Now: clk.now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, srv: srv, h: srv.Handler(), clk: clk, store: st, dir: dir, log: log}
}

type resp struct {
	code   int
	body   []byte
	header http.Header
	cookie *http.Cookie
}

func (r *rig) do(method, path string, body interface{}, cookie *http.Cookie, hdr map[string]string) resp {
	r.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, origin+path, rd)
	if method == http.MethodPost {
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rr := httptest.NewRecorder()
	r.h.ServeHTTP(rr, req)
	out := resp{code: rr.Code, body: rr.Body.Bytes(), header: rr.Header()}
	for _, c := range rr.Result().Cookies() {
		if c.Name == SessionCookie {
			out.cookie = c
		}
	}
	return out
}

func (r *rig) token() string {
	r.t.Helper()
	link, _, ok := r.srv.EnrollmentLink()
	if !ok {
		r.t.Fatal("no enrollment link")
	}
	return link[strings.Index(link, "#enroll=")+len("#enroll="):]
}

func field(t *testing.T, b []byte, path ...string) string {
	t.Helper()
	var v interface{}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	for _, p := range path {
		m, ok := v.(map[string]interface{})
		if !ok {
			t.Fatalf("no %s in %s", p, b)
		}
		v = m[p]
	}
	s, _ := v.(string)
	return s
}

// enroll registers a new operator with a, using the bootstrap link.
func (r *rig) enroll(a *softauthn.Authenticator, name string) *http.Cookie {
	r.t.Helper()
	b := r.do("POST", "/api/enroll/begin", map[string]string{"token": r.token(), "name": name}, nil, nil)
	if b.code != 200 {
		r.t.Fatalf("enroll begin %d %s", b.code, b.body)
	}
	cred := a.Create(field(r.t, b.body, "publicKey", "challenge"))
	cred["ceremony"] = field(r.t, b.body, "ceremony")
	f := r.do("POST", "/api/enroll/finish", cred, nil, nil)
	if f.code != 200 || f.cookie == nil {
		r.t.Fatalf("enroll finish %d %s", f.code, f.body)
	}
	return f.cookie
}

func (r *rig) login(a *softauthn.Authenticator) resp {
	r.t.Helper()
	b := r.do("POST", "/api/login/begin", map[string]string{}, nil, nil)
	if b.code != 200 {
		r.t.Fatalf("login begin %d %s", b.code, b.body)
	}
	as := a.Get(field(r.t, b.body, "publicKey", "challenge"))
	as["ceremony"] = field(r.t, b.body, "ceremony")
	return r.do("POST", "/api/login/finish", as, nil, nil)
}

func TestSecurityHeaders(t *testing.T) {
	r := newRig(t, "")
	res := r.do("GET", "/", nil, nil, nil)
	if res.code != 200 {
		t.Fatalf("index %d", res.code)
	}
	csp := res.header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if res.header.Get("X-Content-Type-Options") != "nosniff" || res.header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("headers %v", res.header)
	}
	if strings.Contains(string(res.body), "<script>") {
		t.Error("inline script in index")
	}
}

// DNS rebinding: a page on another name that resolves to the console must
// not reach it (ST-375).
func TestOtherHostRefused(t *testing.T) {
	r := newRig(t, "")
	res := r.do("GET", "/api/session", nil, nil, map[string]string{"Host": "evil.example:9440"})
	if res.code != http.StatusMisdirectedRequest {
		t.Fatalf("got %d", res.code)
	}
}

func TestEverythingButLoginNeedsSession(t *testing.T) {
	r := newRig(t, "")
	for _, p := range []string{"/api/sensors", "/api/screens", "/api/session", "/api/oidc/link", "/api/operators/unlink-sso"} {
		if c := r.do("GET", p, nil, nil, nil).code; c != http.StatusUnauthorized {
			t.Errorf("%s: %d", p, c)
		}
	}
	if c := r.do("POST", "/api/enroll/invite", map[string]string{}, nil, nil).code; c != http.StatusUnauthorized {
		t.Errorf("invite: %d", c)
	}
}

// The first operator enrolls with a single-use link printed at start; a
// wrong token is refused and five wrong tries burn the link (ST-373).
func TestBootstrapEnrollment(t *testing.T) {
	r := newRig(t, "")
	link, until, ok := r.srv.EnrollmentLink()
	if !ok || !strings.HasPrefix(link, origin+"/#enroll=") || !until.Equal(r.clk.now().Add(EnrollmentTTL)) {
		t.Fatalf("link %q until %v", link, until)
	}
	if c := r.do("POST", "/api/enroll/begin", map[string]string{"token": "wrong", "name": "operador"}, nil, nil).code; c != http.StatusForbidden {
		t.Fatalf("wrong token: %d", c)
	}
	a := softauthn.New("localhost", origin)
	tok := r.token()
	cookie := r.enroll(a, "operador")
	if s := r.do("GET", "/api/session", nil, cookie, nil); s.code != 200 || field(t, s.body, "operator") != "operador" {
		t.Fatalf("session %d %s", s.code, s.body)
	}
	if c := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "other"}, nil, nil).code; c != http.StatusForbidden {
		t.Fatalf("token reused: %d", c)
	}
	if _, _, ok := r.srv.EnrollmentLink(); ok {
		t.Fatal("link still offered after first operator")
	}
	if !strings.Contains(r.log.String(), `"event":"enroll"`) {
		t.Fatalf("no audit line: %s", r.log)
	}
}

func TestBootstrapBurnsAfterFiveWrongTokens(t *testing.T) {
	r := newRig(t, "")
	tok := r.token()
	for i := 0; i < 5; i++ {
		r.do("POST", "/api/enroll/begin", map[string]string{"token": "x", "name": "a"}, nil, nil)
	}
	if c := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "a"}, nil, nil).code; c != http.StatusForbidden {
		t.Fatalf("burned token accepted: %d", c)
	}
}

func TestBootstrapExpires(t *testing.T) {
	r := newRig(t, "")
	tok := r.token()
	r.clk.add(EnrollmentTTL + time.Second)
	if c := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "a"}, nil, nil).code; c != http.StatusForbidden {
		t.Fatalf("expired token accepted: %d", c)
	}
}

func TestLoginWithPasskeyAndSessionLimits(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	r.enroll(a, "operador")
	res := r.login(a)
	if res.code != 200 || res.cookie == nil {
		t.Fatalf("login %d %s", res.code, res.body)
	}
	c := res.cookie
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("cookie %+v", c)
	}
	if code := r.do("GET", "/api/sensors", nil, c, nil).code; code != 200 {
		t.Fatalf("sensors %d", code)
	}
	r.clk.add(SessionIdle + time.Second)
	if code := r.do("GET", "/api/sensors", nil, c, nil).code; code != http.StatusUnauthorized {
		t.Fatalf("idle session alive: %d", code)
	}
	c = r.login(a).cookie
	for i := 0; i < 21; i++ { // active all along, still ends at the absolute limit
		r.clk.add(SessionMax / 20)
		r.do("GET", "/api/session", nil, c, nil)
	}
	if code := r.do("GET", "/api/sensors", nil, c, nil).code; code != http.StatusUnauthorized {
		t.Fatalf("session past absolute limit: %d", code)
	}
	c = r.login(a).cookie
	if code := r.do("POST", "/api/logout", map[string]string{}, c, nil).code; code != 200 {
		t.Fatalf("logout %d", code)
	}
	if code := r.do("GET", "/api/session", nil, c, nil).code; code != http.StatusUnauthorized {
		t.Fatalf("session alive after logout: %d", code)
	}
}

func TestLoginRefusals(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	r.enroll(a, "operador")
	stranger := softauthn.New("localhost", origin)
	if res := r.login(stranger); res.code != http.StatusUnauthorized || res.cookie != nil {
		t.Fatalf("unknown credential: %d", res.code)
	}
	// A ceremony is single use.
	b := r.do("POST", "/api/login/begin", map[string]string{}, nil, nil)
	as := a.Get(field(t, b.body, "publicKey", "challenge"))
	as["ceremony"] = field(t, b.body, "ceremony")
	if c := r.do("POST", "/api/login/finish", as, nil, nil).code; c != 200 {
		t.Fatalf("first %d", c)
	}
	if c := r.do("POST", "/api/login/finish", as, nil, nil).code; c != http.StatusUnauthorized {
		t.Fatalf("replayed ceremony: %d", c)
	}
	// Phished: the browser reports another origin.
	ph := softauthn.New("localhost", "http://localhost:9441")
	ph.ID, ph.Key, ph.Count = a.ID, a.Key, a.Count
	if res := r.login(ph); res.code != http.StatusUnauthorized {
		t.Fatalf("other origin: %d", res.code)
	}
	if !strings.Contains(r.log.String(), `"result":"refused"`) {
		t.Fatalf("refusals not audited: %s", r.log)
	}
}

// CSRF: a POST from another origin, or without one, does nothing (ST-374).
func TestPostNeedsOrigin(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	c := r.enroll(a, "operador")
	for _, o := range []string{"http://evil.example", ""} {
		req := httptest.NewRequest("POST", origin+"/api/logout", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		if o != "" {
			req.Header.Set("Origin", o)
		}
		req.AddCookie(c)
		rr := httptest.NewRecorder()
		r.h.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("origin %q: %d", o, rr.Code)
		}
	}
	if code := r.do("GET", "/api/session", nil, c, nil).code; code != 200 {
		t.Fatal("cross-origin POST logged the operator out")
	}
}

func TestOperatorsPersistAndCounterAdvances(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, dir)
	a := softauthn.New("localhost", origin)
	r.enroll(a, "operador")
	r.login(a)
	st, err := os.Stat(filepath.Join(dir, "operators.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("operators file: %v %v", err, st)
	}
	r2 := newRig(t, dir)
	if _, _, ok := r2.srv.EnrollmentLink(); ok {
		t.Fatal("restart offered a bootstrap link with an operator enrolled")
	}
	if res := r2.login(a); res.code != 200 {
		t.Fatalf("login after restart %d %s", res.code, res.body)
	}
	a.Count = 1 // a clone of the key, behind the stored counter
	if res := r2.login(a); res.code != http.StatusUnauthorized {
		t.Fatalf("cloned key accepted: %d", res.code)
	}
}

// A signed-in operator invites the next one: a new single-use link.
func TestInvite(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	res := r.do("POST", "/api/enroll/invite", map[string]string{}, c, nil)
	link := field(t, res.body, "link")
	if res.code != 200 || !strings.HasPrefix(link, origin+"/#enroll=") {
		t.Fatalf("invite %d %s", res.code, res.body)
	}
	tok := link[strings.Index(link, "=")+1:]
	b := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "operador"}, nil, nil)
	if b.code != http.StatusConflict {
		t.Fatalf("existing name taken over: %d", b.code)
	}
	b = r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "ana"}, nil, nil)
	if b.code != 200 {
		t.Fatalf("invitee: %d %s", b.code, b.body)
	}
}

func TestSensorsComeFromTheCollectorLog(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	r.store.Apply([]byte(`{"result":"accepted","sensor":"dvwa-1604","seq":1,"kind":"heartbeat","host":{"os":"linux Ubuntu 16.04","tier":"legacy-linux"},"at":"2026-11-29T17:59:30Z"}`))
	res := r.do("GET", "/api/sensors", nil, c, nil)
	var out struct {
		Hosts []struct {
			Sensor, OS, Status, Chain string
		} `json:"hosts"`
		Source struct {
			Path     string `json:"path"`
			Readable bool   `json:"readable"`
		} `json:"source"`
	}
	if err := json.Unmarshal(res.body, &out); err != nil || res.code != 200 {
		t.Fatalf("%d %s", res.code, res.body)
	}
	if len(out.Hosts) != 1 || out.Hosts[0].Sensor != "dvwa-1604" || out.Hosts[0].Status != "ok" || out.Hosts[0].Chain != "verified" {
		t.Fatalf("hosts %+v", out.Hosts)
	}
	if out.Source.Path == "" {
		t.Fatal("source path missing")
	}
	if res.header.Get("Cache-Control") != "no-store" {
		t.Fatal("API answer cacheable")
	}
}

// A screen without its component wired to the console says so and carries no
// data (no invented figures shown as real).
func TestScreensCatalog(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	res := r.do("GET", "/api/screens", nil, c, nil)
	var out []Screen
	if err := json.Unmarshal(res.body, &out); err != nil {
		t.Fatal(err)
	}
	if len(out) < 20 {
		t.Fatalf("%d screens", len(out))
	}
	seen := map[string]bool{}
	for _, s := range out {
		if seen[s.ID] {
			t.Fatalf("duplicate %s", s.ID)
		}
		seen[s.ID] = true
		if s.Component == "" || (s.Code != CodeMain && s.Code != CodeBranch && s.Code != CodeSpec) {
			t.Errorf("%s: %+v", s.ID, s)
		}
	}
	for _, s := range out {
		if s.ID == "sensors" && !s.Available {
			t.Fatal("sensors screen not available")
		}
		if s.Code == CodeSpec && s.Available {
			t.Fatalf("%s: a spec-only component shown as available", s.ID)
		}
		if s.ID == "profile" && !s.Available { // sensor-learn.md (S-0051)
			t.Fatal("learned profile screen not available")
		}
	}
}

// Every sign-in event lands in the console's own chained trail, shown on the
// audit screen with its checkpoints verified (BK-CO14).
func TestAuditScreenShowsOwnTrail(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	c := r.enroll(a, "operador")
	r.login(a)
	r.do("POST", "/api/login/begin", map[string]string{}, nil, nil)
	res := r.do("GET", "/api/audit", nil, c, nil)
	if res.code != 200 {
		t.Fatalf("audit %d %s", res.code, res.body)
	}
	var out struct {
		Trails []TrailReport `json:"trails"`
	}
	if err := json.Unmarshal(res.body, &out); err != nil || len(out.Trails) == 0 {
		t.Fatalf("%v %s", err, res.body)
	}
	tr := out.Trails[0]
	if tr.ID != "console" || tr.BrokenAt != 0 || tr.Lines < 2 {
		t.Fatalf("trail %+v", tr)
	}
	seen := map[string]bool{}
	for _, e := range tr.Entries {
		seen[e.Type] = true
	}
	if !seen["console.enroll"] || !seen["console.login"] {
		t.Fatalf("entries %+v", tr.Entries)
	}
	if code := r.do("GET", "/api/audit", nil, nil, nil).code; code != http.StatusUnauthorized {
		t.Fatalf("audit without session: %d", code)
	}
}

// Operators: list, revoke a passkey; the last passkey of the console can
// never be revoked (lockout), and a revoked operator's sessions end (BK-CO15).
func TestOperatorsListAndRevoke(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	ca := r.enroll(a, "operador")
	inv := r.do("POST", "/api/enroll/invite", map[string]string{}, ca, nil)
	tok := field(t, inv.body, "link")
	tok = tok[strings.Index(tok, "=")+1:]
	b := softauthn.New("localhost", origin)
	beg := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "ana"}, nil, nil)
	cred := b.Create(field(t, beg.body, "publicKey", "challenge"))
	cred["ceremony"] = field(t, beg.body, "ceremony")
	cb := r.do("POST", "/api/enroll/finish", cred, nil, nil).cookie
	if cb == nil {
		t.Fatal("second operator not enrolled")
	}
	res := r.do("GET", "/api/operators", nil, ca, nil)
	var out struct {
		Self     string `json:"self"`
		Accounts []struct {
			Name     string `json:"name"`
			Passkeys []struct {
				ID string `json:"id"`
			} `json:"passkeys"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(res.body, &out); err != nil || out.Self != "operador" || len(out.Accounts) != 2 {
		t.Fatalf("%v %s", err, res.body)
	}
	var anaKey, hesKey string
	for _, acc := range out.Accounts {
		if len(acc.Passkeys) != 1 || len(acc.Passkeys[0].ID) != 16 {
			t.Fatalf("account %+v", acc)
		}
		if acc.Name == "ana" {
			anaKey = acc.Passkeys[0].ID
		} else {
			hesKey = acc.Passkeys[0].ID
		}
	}
	if c := r.do("POST", "/api/operators/revoke", map[string]string{"name": "ana", "passkey": anaKey}, ca, nil).code; c != 200 {
		t.Fatalf("revoke %d", c)
	}
	if c := r.do("GET", "/api/session", nil, cb, nil).code; c != http.StatusUnauthorized {
		t.Fatalf("revoked operator still signed in: %d", c)
	}
	if res := r.login(b); res.code != http.StatusUnauthorized {
		t.Fatalf("revoked passkey signed in: %d", res.code)
	}
	if c := r.do("POST", "/api/operators/revoke", map[string]string{"name": "operador", "passkey": hesKey}, ca, nil).code; c != http.StatusConflict {
		t.Fatalf("last passkey revoked: %d", c)
	}
	if c := r.do("POST", "/api/operators/revoke", map[string]string{"name": "ghost", "passkey": "0000000000000000"}, ca, nil).code; c != http.StatusNotFound {
		t.Fatalf("unknown: %d", c)
	}
	if !strings.Contains(r.log.String(), `"event":"revoke"`) {
		t.Fatalf("revoke not audited: %s", r.log)
	}
}

// The signing keys and quorum each fence reported are on the operators screen.
func TestOperatorsShowFenceKeys(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	r.store.Apply([]byte(`{"result":"accepted","sensor":"web","seq":1,"kind":"heartbeat","at":"2026-11-29T17:59:30Z"}`))
	r.store.Apply([]byte(`{"result":"accepted","sensor":"web","seq":2,"kind":"event","event":"policy","policy":{"host":"web","ports":[8080],"required_apply":2,"confirm_seconds":300,"operators":[{"id":"ana","sha256":"ab"}]},"at":"2026-11-29T17:59:31Z"}`))
	res := r.do("GET", "/api/operators", nil, c, nil)
	var out struct {
		Fence []struct {
			Sensor string `json:"sensor"`
			Policy struct {
				RequiredApply int `json:"required_apply"`
			} `json:"policy"`
		} `json:"fence"`
	}
	if err := json.Unmarshal(res.body, &out); err != nil || len(out.Fence) != 1 || out.Fence[0].Sensor != "web" || out.Fence[0].Policy.RequiredApply != 2 {
		t.Fatalf("%v %s", err, res.body)
	}
}

// Roles: the first operator is admin; an admin
// invites admins or approvers; an approver cannot invite nor revoke.
func TestRoles(t *testing.T) {
	r := newRig(t, "")
	ca := r.enroll(softauthn.New("localhost", origin), "operador")
	if s := r.do("GET", "/api/session", nil, ca, nil); field(t, s.body, "role") != "admin" {
		t.Fatalf("first operator: %s", s.body)
	}
	inv := r.do("POST", "/api/enroll/invite", map[string]string{"role": "approver"}, ca, nil)
	if inv.code != 200 || field(t, inv.body, "role") != "approver" {
		t.Fatalf("invite %d %s", inv.code, inv.body)
	}
	if c := r.do("POST", "/api/enroll/invite", map[string]string{"role": "root"}, ca, nil).code; c != 400 {
		t.Fatalf("bad role: %d", c)
	}
	link := field(t, inv.body, "link")
	tok := link[strings.Index(link, "=")+1:]
	b := softauthn.New("localhost", origin)
	beg := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "ana"}, nil, nil)
	cred := b.Create(field(t, beg.body, "publicKey", "challenge"))
	cred["ceremony"] = field(t, beg.body, "ceremony")
	cb := r.do("POST", "/api/enroll/finish", cred, nil, nil).cookie
	if s := r.do("GET", "/api/session", nil, cb, nil); field(t, s.body, "role") != "approver" {
		t.Fatalf("approver session: %s", s.body)
	}
	if c := r.do("POST", "/api/enroll/invite", map[string]string{"role": "approver"}, cb, nil).code; c != http.StatusForbidden {
		t.Fatalf("approver invited: %d", c)
	}
	if c := r.do("POST", "/api/operators/revoke", map[string]string{"name": "operador", "passkey": "0000000000000000"}, cb, nil).code; c != http.StatusForbidden {
		t.Fatalf("approver revoked: %d", c)
	}
}

// The posture badge reads the l7 runtime layer the gate writes from the
// signed bundle, read-only; without it the console says unknown.
func TestPostureBadge(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	if p := r.do("GET", "/api/posture", nil, c, nil); field(t, p.body, "posture") != "unknown" {
		t.Fatalf("no root: %s", p.body)
	}
	root := t.TempDir()
	r.srv.cfg.PostureRoot = root
	dir := filepath.Join(root, "current", "envoy", "possessio", "l7")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{"100": "paranoia", "0": "normal", "garbage": "unknown"} {
		if err := os.WriteFile(filepath.Join(dir, "paranoia"), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		if p := r.do("GET", "/api/posture", nil, c, nil); field(t, p.body, "posture") != want {
			t.Fatalf("%s: %s", v, p.body)
		}
	}
}

// The map: applications from the gate configuration, servers with their
// observed flows, peers in the gate's addresses drawn as the gate (BK-CO20).
func TestMapData(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	gc := filepath.Join(t.TempDir(), "possessio-gate.json")
	if err := os.WriteFile(gc, []byte(`{"defaultOrigin":"https://api.example.com","routes":[{"id":"pix","match":"/pix/**","backend":"legacy-web"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.GateConfig = gc
	r.srv.cfg.GateSources = []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")}
	r.store.Apply([]byte(`{"result":"accepted","sensor":"web","seq":1,"kind":"heartbeat","at":"2026-11-29T17:59:30Z"}`))
	r.store.Apply([]byte(`{"result":"accepted","sensor":"web","seq":2,"kind":"event","event":"flows","flows":[{"dir":"in","local":"10.0.2.15","peer":"10.0.0.5","port":80,"proto":"tcp","count":3},{"dir":"out","local":"10.0.2.15","peer":"10.0.3.9","port":3306,"proto":"tcp","count":1}],"at":"2026-11-29T17:59:31Z"}`))
	res := r.do("GET", "/api/map", nil, c, nil)
	var out struct {
		Apps  []mapApp  `json:"apps"`
		Hosts []mapHost `json:"hosts"`
	}
	if err := json.Unmarshal(res.body, &out); err != nil || res.code != 200 {
		t.Fatalf("%d %s", res.code, res.body)
	}
	if len(out.Apps) != 1 || out.Apps[0].Origin != "https://api.example.com" || out.Apps[0].Backend != "legacy-web" {
		t.Fatalf("apps %+v", out.Apps)
	}
	if len(out.Hosts) != 1 || len(out.Hosts[0].Flows) != 2 || out.Hosts[0].Flows[0].Peer != "gate:10.0.0.5" || out.Hosts[0].Flows[1].Peer != "10.0.3.9" {
		t.Fatalf("hosts %+v", out.Hosts)
	}
}

func TestTrafficEndpoint(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	if res := r.do("GET", "/api/traffic", nil, c, nil); res.code != 200 || strings.Contains(string(res.body), `"gate":`) {
		t.Fatalf("unconfigured: %s", res.body)
	}
	r.srv.cfg.Traffic = traffic.New(true, true)
	r.srv.cfg.Traffic.WAFLine("2026/11/30 12:00:00 possessio-waf: mode=enforce rule_set=coraza")
	gc := filepath.Join(t.TempDir(), "possessio-gate.json")
	if err := os.WriteFile(gc, []byte(`{"routes":[{"id":"pix","match":"/pix/**","require":"dpop+device"},{"id":"rel","match":"/rel/**","mode":"monitor","owner":"team","expiresAt":"2026-12-15T00:00:00Z"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.GateConfig = gc
	res := r.do("GET", "/api/traffic", nil, c, nil)
	var out struct {
		Routes []gateRoute `json:"routes"`
		WAF    struct {
			Mode string `json:"mode"`
		} `json:"waf"`
		Gate struct {
			Hours []traffic.Hour `json:"hours"`
		} `json:"gate"`
	}
	if err := json.Unmarshal(res.body, &out); err != nil || len(out.Routes) != 2 || out.Routes[0].Mode != "enforce" || out.Routes[1].Owner != "team" || out.WAF.Mode != "enforce" || len(out.Gate.Hours) != 24 {
		t.Fatalf("%v %s", err, res.body)
	}
}

// Protections: the policy in force from the gate configuration, and a preview
// that names the loosenings with the control plane's rules (BK-CO23).
func TestPolicyPreview(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "operador")
	gc := filepath.Join(t.TempDir(), "possessio-gate.json")
	if err := os.WriteFile(gc, []byte(`{"gate":{"issuer":"https://gate.example.com"},"routes":[{"id":"pix","match":"/pix/**","require":"dpop+device"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.srv.cfg.GateConfig = gc
	if res := r.do("GET", "/api/policy", nil, c, nil); field(t, res.body, "source") != "gate-config" {
		t.Fatalf("%s", res.body)
	}
	tighter := map[string]interface{}{"policy": map[string]interface{}{"antiDowngrade": true, "routes": []interface{}{map[string]interface{}{"id": "pix", "match": "/pix/**", "require": "dpop+device+mtls"}}}}
	res := r.do("POST", "/api/policy/preview", tighter, c, nil)
	if res.code != 200 || !strings.Contains(string(res.body), `"second_signature":false`) {
		t.Fatalf("tighter %d %s", res.code, res.body)
	}
	monitor := map[string]interface{}{"policy": map[string]interface{}{"antiDowngrade": true, "routes": []interface{}{map[string]interface{}{"id": "pix", "match": "/pix/**", "require": "dpop+device",
		"mode": "monitor", "owner": "team", "setAt": "2026-11-29T00:00:00Z", "expiresAt": "2026-12-10T00:00:00Z"}}}}
	res = r.do("POST", "/api/policy/preview", monitor, c, nil)
	if res.code != 200 || !strings.Contains(string(res.body), `"second_signature":true`) || !strings.Contains(string(res.body), "mode enforce -\\u003e monitor") {
		t.Fatalf("loosening %d %s", res.code, res.body)
	}
	bad := map[string]interface{}{"policy": map[string]interface{}{"antiDowngrade": true, "routes": []interface{}{map[string]interface{}{"id": "pix", "match": "/pix/**", "mode": "monitor"}}}}
	if res := r.do("POST", "/api/policy/preview", bad, c, nil); res.code != http.StatusUnprocessableEntity {
		t.Fatalf("monitor without owner: %d", res.code)
	}
	// posture screen (BK-O56..O58): turning "one device, one account" on tightens; widening the cardinality loosens
	pix := map[string]interface{}{"id": "pix", "match": "/pix/**", "require": "dpop+device"}
	lock := map[string]interface{}{"policy": map[string]interface{}{"antiDowngrade": true, "routes": []interface{}{pix},
		"reonboard": map[string]interface{}{"deviceLock": "under-attack", "cardinality": "one_to_one"}}}
	if res := r.do("POST", "/api/policy/preview", lock, c, nil); res.code != 200 || !strings.Contains(string(res.body), `"second_signature":false`) {
		t.Fatalf("device lock %d %s", res.code, res.body)
	}
	shared := map[string]interface{}{"policy": map[string]interface{}{"antiDowngrade": true, "routes": []interface{}{pix},
		"reonboard": map[string]interface{}{"cardinality": "many_to_many", "maxAccountsPerPasskey": 3}}}
	if res := r.do("POST", "/api/policy/preview", shared, c, nil); res.code != 200 || !strings.Contains(string(res.body), `"second_signature":true`) ||
		!strings.Contains(string(res.body), "reonboard: cardinality") {
		t.Fatalf("shared accounts %d %s", res.code, res.body)
	}
	badLock := map[string]interface{}{"policy": map[string]interface{}{"antiDowngrade": true, "routes": []interface{}{pix}, "reonboard": map[string]interface{}{"deviceLock": "sometimes"}}}
	if res := r.do("POST", "/api/policy/preview", badLock, c, nil); res.code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown device lock: %d", res.code)
	}
}
