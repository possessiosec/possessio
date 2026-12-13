// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/collectorlog"
	"possessiosec.com/possessio/go/console/internal/softauthn"
)

// fakeIDP is a minimal OpenID provider: discovery, JWKS, authorize (by hand) and token.
type fakeIDP struct {
	t      *testing.T
	srv    *httptest.Server
	key    *ecdsa.PrivateKey
	now    func() time.Time
	mu     sync.Mutex
	codes  map[string]authReq
	sub    string
	tweak  func(header, claims map[string]any) // changes the next ID token
	secret string
	issued []string // every code and ID token handed out, to look for them in logs (ST-425)
}

type authReq struct{ nonce, challenge, redirect string }

func newFakeIDP(t *testing.T, now func() time.Time) *fakeIDP {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIDP{t: t, key: k, now: now, codes: map[string]authReq{}, sub: "user-1", secret: "s3cret:&"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub, _ := k.PublicKey.Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
			"x": b64.EncodeToString(pub[1:33]), "y": b64.EncodeToString(pub[33:])}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		id, sec, _ := r.BasicAuth()
		if id != "console" || sec != url.QueryEscape(f.secret) || r.ParseForm() != nil {
			http.Error(w, "client", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		a, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		if !ok || pkceChallenge(r.PostForm.Get("code_verifier")) != a.challenge || r.PostForm.Get("redirect_uri") != a.redirect {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "x", "token_type": "Bearer", "id_token": f.idToken(a.nonce)})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIDP) idToken(nonce string) string {
	now := f.now().Unix()
	h := map[string]any{"alg": "ES256", "kid": "k1", "typ": "JWT"}
	c := map[string]any{"iss": f.srv.URL, "sub": f.sub, "aud": "console", "nonce": nonce, "iat": now, "exp": now + 300}
	if f.tweak != nil {
		f.tweak(h, c)
		f.tweak = nil
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	in := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, f.key, d[:])
	if err != nil {
		f.t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	tok := in + "." + b64.EncodeToString(sig)
	f.mu.Lock()
	f.issued = append(f.issued, tok)
	f.mu.Unlock()
	return tok
}

// authorize plays the user signing in at the provider: it returns the callback query.
func (f *fakeIDP) authorize(t *testing.T, authURL string) url.Values {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, f.srv.URL+"/authorize?") {
		t.Fatalf("auth url %q", authURL)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "console" || q.Get("code_challenge_method") != "S256" || q.Get("scope") != "openid" {
		t.Fatalf("auth params %v", q)
	}
	code := b64.EncodeToString(random(16))
	f.mu.Lock()
	f.codes[code] = authReq{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
	f.issued = append(f.issued, code)
	f.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}}
}

func newOIDCRig(t *testing.T, acr ...string) (*rig, *fakeIDP) {
	t.Helper()
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 11, 29, 18, 0, 0, 0, time.UTC)}
	idp := newFakeIDP(t, clk.now)
	st := collectorlog.NewStore()
	r := &rig{t: t, clk: clk, store: st, dir: dir}
	srv, err := New(Config{Origin: origin, StateDir: dir, Store: st, Source: collectorlog.NewTailer(filepath.Join(dir, "none.jsonl"), st),
		Heartbeat: time.Minute, Now: clk.now, Log: &strings.Builder{},
		OIDC: &OIDC{Issuer: idp.srv.URL, ClientID: "console", ClientSecret: idp.secret, ACR: acr, Label: "Corp"}})
	if err != nil {
		t.Fatal(err)
	}
	r.srv, r.h = srv, srv.Handler()
	return r, idp
}

// start begins a ceremony (sign-in, or linking with a session) and returns the provider URL and the browser cookie.
func (r *rig) start(path string, session *http.Cookie) (string, *http.Cookie) {
	r.t.Helper()
	req := httptest.NewRequest("POST", origin+path, strings.NewReader("{}"))
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	if session != nil {
		req.AddCookie(session)
	}
	rr := httptest.NewRecorder()
	r.h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		r.t.Fatalf("%s: %d %s", path, rr.Code, rr.Body)
	}
	var bind *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == oidcCookie {
			bind = c
		}
	}
	if bind == nil || bind.SameSite != http.SameSiteLaxMode || !bind.HttpOnly || !bind.Secure || bind.Path != "/oidc/" {
		r.t.Fatalf("binding cookie %+v", bind)
	}
	return field(r.t, rr.Body.Bytes(), "url"), bind
}

// callback returns the #sso= code and the session cookie, if any.
func (r *rig) callback(q url.Values, bind *http.Cookie) (string, *http.Cookie) {
	r.t.Helper()
	req := httptest.NewRequest("GET", origin+"/oidc/callback?"+q.Encode(), nil)
	if bind != nil {
		req.AddCookie(bind)
	}
	rr := httptest.NewRecorder()
	r.h.ServeHTTP(rr, req)
	loc := rr.Header().Get("Location")
	if rr.Code != http.StatusSeeOther || !strings.HasPrefix(loc, origin+"/#sso=") {
		r.t.Fatalf("callback %d %q", rr.Code, loc)
	}
	var se *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == SessionCookie {
			se = c
		}
	}
	return strings.TrimPrefix(loc, origin+"/#sso="), se
}

func (r *rig) linked(t *testing.T, idp *fakeIDP) *http.Cookie {
	t.Helper()
	a := softauthn.New("localhost", origin)
	ck := r.enroll(a, "ana")
	u, bind := r.start("/api/oidc/link", ck)
	if code, _ := r.callback(idp.authorize(t, u), bind); code != "linked" {
		t.Fatalf("link: %s", code)
	}
	return ck
}

func TestOIDCOffByDefault(t *testing.T) {
	r := newRig(t, "")
	if o := r.do("GET", "/api/signin-options", nil, nil, nil); o.code != 200 || !strings.Contains(string(o.body), `"sso":false`) {
		t.Fatalf("%d %s", o.code, o.body)
	}
	if b := r.do("POST", "/api/oidc/begin", map[string]string{}, nil, nil); b.code != http.StatusConflict && b.code != http.StatusNotFound {
		t.Fatalf("begin without OIDC: %d", b.code)
	}
}

func TestOIDCLinkThenSignIn(t *testing.T) {
	r, idp := newOIDCRig(t)
	if o := r.do("GET", "/api/signin-options", nil, nil, nil); !strings.Contains(string(o.body), `"label":"Corp"`) {
		t.Fatalf("%s", o.body)
	}
	ck := r.linked(t, idp)
	ops := r.do("GET", "/api/operators", nil, ck, nil)
	if !strings.Contains(string(ops.body), `"issuer":"`+idp.srv.URL+`"`) || strings.Contains(string(ops.body), "user-1") {
		t.Fatalf("operators must show the link without the subject: %s", ops.body)
	}
	u, bind := r.start("/api/oidc/begin", nil)
	code, se := r.callback(idp.authorize(t, u), bind)
	if code != "ok" || se == nil {
		t.Fatalf("sign-in: %s %v", code, se)
	}
	if s := r.do("GET", "/api/session", nil, se, nil); field(t, s.body, "operator") != "ana" {
		t.Fatalf("%s", s.body)
	}
}

// ST-420 (alg none, HS256, unpublished kid), ST-422 (issuer, audience, azp), ST-424 (nonce, exp, iat); BK-CO25.
func TestOIDCRefusals(t *testing.T) {
	cases := []struct {
		name  string
		tweak func(h, c map[string]any)
	}{
		{"nonce", func(h, c map[string]any) { c["nonce"] = "other" }},
		{"audience", func(h, c map[string]any) { c["aud"] = "someone-else" }},
		{"azp", func(h, c map[string]any) { c["aud"] = []any{"console", "other"} }},
		{"issuer", func(h, c map[string]any) { c["iss"] = "https://evil.example" }},
		{"expired", func(h, c map[string]any) { c["exp"] = c["iat"].(int64) - 120 }},
		{"iat future", func(h, c map[string]any) { c["iat"] = c["iat"].(int64) + 600 }},
		{"alg none", func(h, c map[string]any) { h["alg"] = "none" }},
		{"alg HS256", func(h, c map[string]any) { h["alg"] = "HS256" }},
		{"unknown kid", func(h, c map[string]any) { h["kid"] = "k2" }},
		{"no sub", func(h, c map[string]any) { delete(c, "sub") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, idp := newOIDCRig(t)
			r.linked(t, idp)
			u, bind := r.start("/api/oidc/begin", nil)
			idp.tweak = tc.tweak
			if code, se := r.callback(idp.authorize(t, u), bind); code != "refused" || se != nil {
				t.Fatalf("%s: %s %v", tc.name, code, se)
			}
		})
	}
}

// ST-421 (login CSRF: state bound to the browser cookie, single use), ST-424 (callback replay, TTL); BK-CO24.
func TestOIDCBrowserBindingAndSingleUse(t *testing.T) {
	r, idp := newOIDCRig(t)
	r.linked(t, idp)
	u, bind := r.start("/api/oidc/begin", nil)
	q := idp.authorize(t, u)
	if code, se := r.callback(q, nil); code != "refused" || se != nil { // another browser: no binding cookie
		t.Fatalf("without cookie: %s", code)
	}
	if code, _ := r.callback(q, bind); code != "expired" { // the state was spent by the try above
		t.Fatalf("replay: %s", code)
	}
	u, _ = r.start("/api/oidc/begin", nil)
	other := &http.Cookie{Name: oidcCookie, Value: "attacker", Path: "/oidc/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
	if code, _ := r.callback(idp.authorize(t, u), other); code != "refused" {
		t.Fatal("foreign cookie accepted")
	}
	u, bind = r.start("/api/oidc/begin", nil)
	q = idp.authorize(t, u)
	r.clk.add(oidcTTL + time.Second)
	if code, _ := r.callback(q, bind); code != "expired" {
		t.Fatal("ceremony outlived its TTL")
	}
	if code, _ := r.callback(url.Values{"error": {"access_denied"}, "state": {"nope"}}, nil); code != "expired" {
		t.Fatal("provider error without ceremony")
	}
}

// ST-423: only identities the account linked with its passkey sign in; unlink stops SSO; BK-CO26.
func TestOIDCUnlinkedAndTaken(t *testing.T) {
	r, idp := newOIDCRig(t)
	ck := r.linked(t, idp)
	idp.sub = "user-2"
	u, bind := r.start("/api/oidc/begin", nil)
	if code, se := r.callback(idp.authorize(t, u), bind); code != "unlinked" || se != nil {
		t.Fatalf("unlinked subject signed in: %s", code)
	}
	// a second account cannot take ana's identity
	inv := r.do("POST", "/api/enroll/invite", map[string]string{"role": "approver"}, ck, nil)
	tok := field(t, inv.body, "link")
	tok = tok[strings.Index(tok, "#enroll=")+len("#enroll="):]
	b := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "bia"}, nil, nil)
	a := softauthn.New("localhost", origin)
	cred := a.Create(field(t, b.body, "publicKey", "challenge"))
	cred["ceremony"] = field(t, b.body, "ceremony")
	bia := r.do("POST", "/api/enroll/finish", cred, nil, nil).cookie
	idp.sub = "user-1"
	u, bind = r.start("/api/oidc/link", bia)
	if code, _ := r.callback(idp.authorize(t, u), bind); code != "taken" {
		t.Fatalf("taken: %s", code)
	}
	// bia (approver) cannot unlink ana; ana can unlink herself, and then sign-in by SSO stops
	id := ssoID(idp.srv.URL, "user-1")
	if x := r.do("POST", "/api/operators/unlink-sso", map[string]string{"name": "ana", "id": id}, bia, nil); x.code != http.StatusForbidden {
		t.Fatalf("approver unlinked another: %d", x.code)
	}
	if x := r.do("POST", "/api/operators/unlink-sso", map[string]string{"name": "ana", "id": id}, ck, nil); x.code != 200 {
		t.Fatalf("unlink: %d %s", x.code, x.body)
	}
	u, bind = r.start("/api/oidc/begin", nil)
	if code, _ := r.callback(idp.authorize(t, u), bind); code != "unlinked" {
		t.Fatalf("after unlink: %s", code)
	}
}

// ST-423: optional acr requirement.
func TestOIDCRequiredACR(t *testing.T) {
	r, idp := newOIDCRig(t, "phishing-resistant")
	idp.tweak = func(h, c map[string]any) { c["acr"] = "phishing-resistant" }
	r.linked(t, idp)
	u, bind := r.start("/api/oidc/begin", nil)
	idp.tweak = func(h, c map[string]any) { c["acr"] = "pwd" }
	if code, _ := r.callback(idp.authorize(t, u), bind); code != "refused" {
		t.Fatalf("weak acr: %s", code)
	}
}

// ST-426: https issuer only (http on loopback for tests); BK-CO24.
func TestOIDCConfigRefused(t *testing.T) {
	for _, iss := range []string{"http://idp.example", "ftp://x", "https://x/?a=1", ""} {
		if _, err := newOIDC(OIDC{Issuer: iss, ClientID: "c", ClientSecret: "s"}, time.Now); err == nil {
			t.Fatalf("issuer %q accepted", iss)
		}
	}
	if _, err := newOIDC(OIDC{Issuer: "https://idp.example", ClientID: "c"}, time.Now); err == nil {
		t.Fatal("missing secret accepted")
	}
}

// ST-426: a hostile discovery (another issuer, a plain http or credentialed endpoint, a redirect to another host)
// is refused, and the console never follows it; BK-CO24.
func TestOIDCHostileDiscoveryRefused(t *testing.T) {
	var srvURL string
	var doc map[string]string
	redirect := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if redirect {
			http.Redirect(w, r, "https://evil.example/.well-known/openid-configuration", http.StatusFound)
			return
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	srvURL = srv.URL
	good := func() map[string]string {
		return map[string]string{"issuer": srvURL, "authorization_endpoint": srvURL + "/a", "token_endpoint": srvURL + "/t", "jwks_uri": srvURL + "/k"}
	}
	for name, mut := range map[string]func(m map[string]string){
		"other issuer":       func(m map[string]string) { m["issuer"] = "https://evil.example" },
		"issuer slash":       func(m map[string]string) { m["issuer"] = srvURL + "/" },
		"http token":         func(m map[string]string) { m["token_endpoint"] = "http://idp.example/t" },
		"http jwks":          func(m map[string]string) { m["jwks_uri"] = "http://10.0.0.5/k" },
		"credentials in url": func(m map[string]string) { m["token_endpoint"] = "https://u:p@idp.example/t" },
		"fragment":           func(m map[string]string) { m["authorization_endpoint"] = srvURL + "/a#x" },
		"redirect":           func(map[string]string) { redirect = true },
	} {
		doc, redirect = good(), false
		mut(doc)
		o, err := newOIDC(OIDC{Issuer: srvURL, ClientID: "c", ClientSecret: "s", HTTP: srv.Client()}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.discovery(time.Now()); err == nil {
			t.Errorf("%s: hostile discovery accepted", name)
		}
	}
	doc, redirect = good(), false
	o, _ := newOIDC(OIDC{Issuer: srvURL, ClientID: "c", ClientSecret: "s", HTTP: srv.Client()}, time.Now)
	if _, err := o.discovery(time.Now()); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// ST-425: the authorization code and the ID token never reach the console's log, its audit trail or the browser;
// the callback answers with no-referrer and sends the browser only a fixed code; BK-CO26.
func TestOIDCCodeAndTokenNeverLeak(t *testing.T) {
	r, idp := newOIDCRig(t)
	var logBuf strings.Builder
	r.srv.cfg.Log = &logBuf
	r.linked(t, idp)
	u, bind := r.start("/api/oidc/begin", nil)
	q := idp.authorize(t, u)
	req := httptest.NewRequest("GET", origin+"/oidc/callback?"+q.Encode(), nil)
	req.AddCookie(bind)
	rr := httptest.NewRecorder()
	r.h.ServeHTTP(rr, req)
	if rr.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("callback without no-referrer: %v", rr.Header())
	}
	if loc := rr.Header().Get("Location"); loc != origin+"/#sso=ok" {
		t.Fatalf("browser got %q", loc)
	}
	var files strings.Builder
	state := os.DirFS(r.dir)
	_ = fs.WalkDir(state, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := fs.ReadFile(state, p)
			files.Write(b)
		}
		return nil
	})
	idp.mu.Lock()
	defer idp.mu.Unlock()
	if len(idp.issued) < 4 {
		t.Fatalf("expected codes and tokens, got %d", len(idp.issued))
	}
	for _, v := range idp.issued {
		for where, text := range map[string]string{"log": logBuf.String(), "state dir": files.String(), "response": rr.Body.String() + rr.Header().Get("Location")} {
			if strings.Contains(text, v) || strings.Contains(text, v[:16]) {
				t.Fatalf("a code or ID token reached the %s", where)
			}
		}
	}
	if !strings.Contains(files.String(), "sso") || !strings.Contains(logBuf.String(), "sso") {
		t.Fatal("control: the sign-in must be in the trail")
	}
}
