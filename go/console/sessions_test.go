// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/console/internal/softauthn"
)

// recreate is what apps.sh apply does to the console: the process ends and a
// new container starts on the same state directory. graceful=false is a kill.
func (r *rig) recreate(graceful bool) *rig {
	r.t.Helper()
	if graceful {
		if err := r.srv.Close(); err != nil {
			r.t.Fatal(err)
		}
	}
	return newRigAt(r.t, r.dir, r.clk.t)
}

func (r *rig) signedIn(c *http.Cookie) bool {
	r.t.Helper()
	switch code := r.do("GET", "/api/session", nil, c, nil).code; code {
	case http.StatusOK:
		return true
	case http.StatusUnauthorized:
		return false
	default:
		r.t.Fatalf("session: %d", code)
		return false
	}
}

func (r *rig) sessionsFile() string { return filepath.Join(r.dir, sessionsFile) }

// BK-CO34: an operator stays signed in when the console container is recreated.
func TestSessionSurvivesRecreation(t *testing.T) {
	for _, graceful := range []bool{true, false} {
		r := newRig(t, "")
		c := r.enroll(softauthn.New("localhost", origin), "ana")
		r = r.recreate(graceful)
		if !r.signedIn(c) {
			t.Fatalf("graceful=%v: signed out by the recreation", graceful)
		}
		if got := field(t, r.do("GET", "/api/session", nil, c, nil).body, "operator"); got != "ana" {
			t.Fatalf("operator %q", got)
		}
	}
}

// ST-1194: the file never holds what the browser sends, and only its owner reads it.
func TestSessionFileHoldsOnlyTheHash(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "ana")
	b, err := os.ReadFile(r.sessionsFile())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), c.Value) {
		t.Fatal("the cookie value is on disk")
	}
	fi, err := os.Stat(r.sessionsFile())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", err, fi.Mode())
	}
	var f struct {
		Sessions []struct {
			ID string `json:"id"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Sessions) != 1 {
		t.Fatalf("%v %s", err, b)
	}
	if r.do("GET", "/api/operators", nil, nil, map[string]string{"Cookie": SessionCookie + "=" + f.Sessions[0].ID}).code != 401 ||
		r.do("GET", "/api/operators", nil, nil, map[string]string{"Cookie": SessionCookie + "=" + c.Value}).code != 200 {
		t.Fatal("the stored hash works as a cookie")
	}
}

// The recreation never extends a session: idle and absolute limits keep counting.
func TestSessionLimitsCrossRecreation(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "ana")
	r.clk.t = r.clk.t.Add(SessionIdle + 2*time.Minute)
	if r = r.recreate(false); r.signedIn(c) {
		t.Fatal("idle session came back")
	}

	r = newRig(t, "")
	c = r.enroll(softauthn.New("localhost", origin), "ana")
	for i := 0; i < 24; i++ { // active every 20 minutes, recreated each time, for 8 hours
		r.clk.t = r.clk.t.Add(20 * time.Minute)
		if !r.signedIn(c) {
			t.Fatalf("active session lost after %d steps", i)
		}
		r = r.recreate(false)
	}
	r.clk.t = r.clk.t.Add(time.Minute)
	if r.signedIn(c) {
		t.Fatal("session passed the absolute limit")
	}
}

// ST-1194: a signed-out session does not come back with the next container.
func TestLogoutHoldsAfterRecreation(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "ana")
	if code := r.do("POST", "/api/logout", map[string]string{}, c, nil).code; code != 200 {
		t.Fatal(code)
	}
	if r = r.recreate(false); r.signedIn(c) {
		t.Fatal("signed-out session came back")
	}
}

// ST-1194: when the file cannot be rewritten, sign-out removes it, so nothing on disk revives the session.
func TestLogoutWithoutWriteDropsTheFile(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "ana")
	if err := os.Mkdir(r.sessionsFile()+".tmp", 0o700); err != nil { // the temporary file cannot be created
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.sessionsFile()+".tmp", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := r.do("POST", "/api/logout", map[string]string{}, c, nil).code; code != 200 {
		t.Fatal(code)
	}
	if !strings.Contains(r.log.String(), `"event":"sessions"`) {
		t.Fatal("the failed write is not in the trail")
	}
	if r = r.recreate(false); r.signedIn(c) {
		t.Fatal("signed-out session came back")
	}
}

// ST-1194: changing an operator's passkeys ends that operator's sessions, on
// the running console and when operators.json changed while it was down.
func TestPasskeyChangeEndsSessions(t *testing.T) {
	r := newRig(t, "")
	c := r.enroll(softauthn.New("localhost", origin), "ana")
	second := StoredPasskey{Created: r.clk.t}
	second.ID = []byte("second passkey")
	r.srv.ops.mu.Lock()
	r.srv.ops.list[0].Credentials = append(r.srv.ops.list[0].Credentials, second)
	err := r.srv.ops.save()
	r.srv.ops.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if r.signedIn(c) {
		t.Fatal("session outlived a passkey change")
	}

	a := softauthn.New("localhost", origin)
	r = newRig(t, "")
	c = r.enroll(a, "ana")
	b, err := os.ReadFile(filepath.Join(r.dir, operatorsFile))
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]interface{}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	f["operators"].([]interface{})[0].(map[string]interface{})["credentials"] = []interface{}{}
	if b, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, operatorsFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if r = r.recreate(false); r.signedIn(c) {
		t.Fatal("session outlived a passkey removed while the console was down")
	}
}

// Another sign-in with the same passkey changes only its counter: the first browser stays signed in.
func TestSecondSignInKeepsTheFirst(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	first := r.enroll(a, "ana")
	second := r.login(a)
	if second.code != 200 || !r.signedIn(first) || !r.signedIn(second.cookie) {
		t.Fatalf("login %d", second.code)
	}
	if r = r.recreate(false); !r.signedIn(first) || !r.signedIn(second.cookie) {
		t.Fatal("a session was lost")
	}
}

// ST-1194: a damaged, foreign or future file means nobody is signed in; the console still starts.
func TestDamagedSessionFileFailsClosed(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	c := r.enroll(a, "ana")
	good, err := os.ReadFile(r.sessionsFile())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"cut":           string(good[:len(good)/2]),
		"empty":         "",
		"version":       strings.Replace(string(good), `"version":1`, `"version":2`, 1),
		"unknown field": strings.Replace(string(good), `"version":1`, `"version":1,"x":1`, 1),
		"future":        strings.ReplaceAll(string(good), "2026-11-29", "2026-12-29"),
		"operator":      strings.Replace(string(good), `"ana"`, `"bob"`, 1),
	} {
		if body == string(good) {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if err := os.WriteFile(r.sessionsFile(), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		n := r.recreate(false)
		if n.signedIn(c) {
			t.Fatalf("%s: session accepted", name)
		}
		if res := n.login(a); res.code != 200 || !n.signedIn(res.cookie) {
			t.Fatalf("%s: cannot sign in again: %d", name, res.code)
		}
	}
}

// ST-1194: a sessions.json open to the group or to others is refused, never
// read: nobody is signed in by it, the operator signs in again and the file
// written next is 0600 again.
func TestOpenSessionFileIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o640, 0o604, 0o666} {
		r := newRig(t, "")
		a := softauthn.New("localhost", origin)
		c := r.enroll(a, "ana")
		if err := os.Chmod(r.sessionsFile(), mode); err != nil {
			t.Fatal(err)
		}
		n := r.recreate(false)
		if n.signedIn(c) {
			t.Fatalf("%v: session read from a file open to others", mode)
		}
		if !strings.Contains(n.log.String(), `"event":"sessions"`) {
			t.Fatalf("%v: the refusal is not in the trail", mode)
		}
		if res := n.login(a); res.code != 200 || !n.signedIn(res.cookie) {
			t.Fatalf("%v: cannot sign in again: %d", mode, res.code)
		}
		if fi, err := os.Stat(n.sessionsFile()); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%v: rewritten as %v %v", mode, fi.Mode(), err)
		}
	}
}

// ST-1194: a temporary file left behind with a looser mode does not pass that
// mode on to sessions.json.
func TestStaleTemporaryFileKeepsNoMode(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o666} {
		r := newRig(t, "")
		c := r.enroll(softauthn.New("localhost", origin), "ana")
		if err := os.WriteFile(r.sessionsFile()+".tmp", []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(r.sessionsFile()+".tmp", mode); err != nil { // past the umask
			t.Fatal(err)
		}
		if code := r.do("POST", "/api/logout", map[string]string{}, c, nil).code; code != 200 {
			t.Fatal(code)
		}
		fi, err := os.Stat(r.sessionsFile())
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%v: sessions.json %v %v", mode, fi.Mode(), err)
		}
		if _, err := os.Stat(r.sessionsFile() + ".tmp"); !os.IsNotExist(err) {
			t.Fatalf("%v: temporary file left: %v", mode, err)
		}
	}
}

// ST-1194: one bad entry makes the whole file count as nothing, even the good
// entries before it.
func TestPartlyDamagedSessionFileFailsClosed(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	c := r.enroll(a, "ana")
	good, err := os.ReadFile(r.sessionsFile())
	if err != nil {
		t.Fatal(err)
	}
	var f storedSessions
	if err := json.Unmarshal(good, &f); err != nil || len(f.Sessions) != 1 {
		t.Fatalf("%v %s", err, good)
	}
	bad := f.Sessions[0]
	bad.ID = "not hex"
	f.Sessions = append(f.Sessions, bad) // after the good one
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.sessionsFile(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	n := r.recreate(false)
	if n.signedIn(c) {
		t.Fatal("the good entry above a bad one was loaded")
	}
	if res := n.login(a); res.code != 200 || !n.signedIn(res.cookie) {
		t.Fatalf("cannot sign in again: %d", res.code)
	}
}

// tamper rewrites the times of the only stored session.
func (r *rig) tamper(created, seen time.Time) {
	r.t.Helper()
	b, err := os.ReadFile(r.sessionsFile())
	if err != nil {
		r.t.Fatal(err)
	}
	var f storedSessions
	if err := json.Unmarshal(b, &f); err != nil || len(f.Sessions) != 1 {
		r.t.Fatalf("%v %s", err, b)
	}
	f.Sessions[0].Created, f.Sessions[0].Seen = created, seen
	if b, err = json.Marshal(f); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.sessionsFile(), b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// ST-1194: the server checks the limits on every request, also with times
// edited in the file. A start or a last use far ahead is refused; one within
// the clock skew counts as now, so no edit buys more than SessionMax.
func TestTamperedSessionTimesAreCapped(t *testing.T) {
	for name, c := range map[string]struct{ created, seen time.Duration }{
		"start a year ahead":    {365 * 24 * time.Hour, 0},
		"last use a year ahead": {0, 365 * 24 * time.Hour},
		"both a day ahead":      {24 * time.Hour, 24 * time.Hour},
	} {
		r := newRig(t, "")
		ck := r.enroll(softauthn.New("localhost", origin), "ana")
		r.tamper(r.clk.t.Add(c.created), r.clk.t.Add(c.seen))
		if r = r.recreate(false); r.signedIn(ck) {
			t.Fatalf("%s: accepted", name)
		}
	}

	r := newRig(t, "")
	ck := r.enroll(softauthn.New("localhost", origin), "ana")
	ahead := r.clk.t.Add(sessionSkew - time.Second)
	r.tamper(ahead, ahead)
	if r = r.recreate(false); !r.signedIn(ck) {
		t.Fatal("a time within the skew was refused")
	}
	for i := 0; i < 24; i++ { // active, so only the absolute limit ends it
		r.clk.t = r.clk.t.Add(20 * time.Minute)
		if !r.signedIn(ck) {
			t.Fatalf("lost after %d steps", i)
		}
	}
	r.clk.t = r.clk.t.Add(30 * time.Second)
	if r.signedIn(ck) {
		t.Fatal("the skew bought time past SessionMax")
	}
}

// stored counts the sessions of each operator in sessions.json.
func (r *rig) stored() map[string]int {
	r.t.Helper()
	b, err := os.ReadFile(r.sessionsFile())
	if err != nil {
		r.t.Fatal(err)
	}
	var f storedSessions
	if err := json.Unmarshal(b, &f); err != nil {
		r.t.Fatalf("%v %s", err, b)
	}
	out := map[string]int{}
	for _, x := range f.Sessions {
		out[x.Operator]++
	}
	return out
}

// inMemory counts the sessions of op in the running console's table.
func (r *rig) inMemory(op string) int {
	r.srv.mu.Lock()
	defer r.srv.mu.Unlock()
	n := 0
	for _, se := range r.srv.sessions {
		if se.operator == op {
			n++
		}
	}
	return n
}

// ST-1194: removing one passkey of an operator, through the operators screen,
// ends every session of that operator at once, in memory and in the file,
// while the admin who did it stays in. Removing the operator does the same.
func TestRevokeEndsEverySessionOfTheOperator(t *testing.T) {
	r := newRig(t, "")
	ca := r.enroll(softauthn.New("localhost", origin), "operador")
	inv := r.do("POST", "/api/enroll/invite", map[string]string{}, ca, nil)
	tok := field(t, inv.body, "link")
	tok = tok[strings.Index(tok, "=")+1:]
	b := softauthn.New("localhost", origin)
	beg := r.do("POST", "/api/enroll/begin", map[string]string{"token": tok, "name": "ana"}, nil, nil)
	cred := b.Create(field(t, beg.body, "publicKey", "challenge"))
	cred["ceremony"] = field(t, beg.body, "ceremony")
	if r.do("POST", "/api/enroll/finish", cred, nil, nil).cookie == nil {
		t.Fatal("ana not enrolled")
	}
	second := StoredPasskey{Created: r.clk.t}
	second.ID = []byte("second passkey")
	r.srv.ops.mu.Lock()
	for i := range r.srv.ops.list {
		if r.srv.ops.list[i].Name == "ana" {
			r.srv.ops.list[i].Credentials = append(r.srv.ops.list[i].Credentials, second)
		}
	}
	err := r.srv.ops.save()
	r.srv.ops.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var browsers []*http.Cookie // ana, signed in from three browsers after the change
	for i := 0; i < 3; i++ {
		res := r.login(b)
		if res.code != 200 {
			t.Fatalf("login %d", res.code)
		}
		browsers = append(browsers, res.cookie)
	}
	if got := r.stored()["ana"]; got < 3 {
		t.Fatalf("stored %d sessions of ana", got)
	}

	res := r.do("POST", "/api/operators/revoke", map[string]string{"name": "ana", "passkey": passkeyID(second.ID)}, ca, nil)
	if res.code != 200 || strings.Contains(string(res.body), "true") {
		t.Fatalf("revoke %d %s", res.code, res.body)
	}
	if got := r.stored(); got["ana"] != 0 || got["operador"] != 1 {
		t.Fatalf("after the revoke the file holds %v", got)
	}
	if n := r.inMemory("ana"); n != 0 {
		t.Fatalf("%d sessions of ana left in memory", n)
	}
	for i, c := range browsers {
		if r.signedIn(c) {
			t.Fatalf("browser %d still signed in", i)
		}
	}
	if !r.signedIn(ca) {
		t.Fatal("the admin was signed out")
	}

	// the remaining passkey signs in again; removing it removes the operator and that session
	res = r.login(b)
	if res.code != 200 {
		t.Fatalf("login %d", res.code)
	}
	var keep string
	r.srv.ops.mu.Lock()
	for _, op := range r.srv.ops.list {
		if op.Name == "ana" {
			keep = passkeyID(op.Credentials[0].ID)
		}
	}
	r.srv.ops.mu.Unlock()
	rv := r.do("POST", "/api/operators/revoke", map[string]string{"name": "ana", "passkey": keep}, ca, nil)
	if rv.code != 200 || !strings.Contains(string(rv.body), `"operator_removed":true`) {
		t.Fatalf("remove %d %s", rv.code, rv.body)
	}
	if got := r.stored()["ana"]; got != 0 || r.inMemory("ana") != 0 || r.signedIn(res.cookie) {
		t.Fatalf("removed operator still has sessions: file %d", got)
	}
}

// ST-1194: a passkey removed from operators.json while the console was down
// leaves nothing in the table of the next one: the entry is not even loaded.
func TestPasskeyRemovedWhileDownIsNotLoaded(t *testing.T) {
	r := newRig(t, "")
	r.enroll(softauthn.New("localhost", origin), "ana")
	b, err := os.ReadFile(filepath.Join(r.dir, operatorsFile))
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]interface{}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	f["operators"].([]interface{})[0].(map[string]interface{})["credentials"] = []interface{}{map[string]interface{}{"id": "AQID", "sign_count": 0}}
	if b, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, operatorsFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if r = r.recreate(false); r.inMemory("ana") != 0 {
		t.Fatal("a session of an older set of passkeys was loaded")
	}
}

// ST-1194: unlinking the company identity ends the sessions it opened, in
// memory and in the file; the passkey session of the same operator stays.
func TestUnlinkSSOEndsTheSessionsItOpened(t *testing.T) {
	r, idp := newOIDCRig(t)
	ck := r.linked(t, idp)
	u, bind := r.start("/api/oidc/begin", nil)
	code, sso := r.callback(idp.authorize(t, u), bind)
	if code != "ok" || sso == nil || !r.signedIn(sso) {
		t.Fatalf("sso sign-in: %s", code)
	}
	if got := r.stored()["ana"]; got != 2 {
		t.Fatalf("stored %d sessions of ana", got)
	}
	id := ssoID(idp.srv.URL, "user-1")
	if x := r.do("POST", "/api/operators/unlink-sso", map[string]string{"name": "ana", "id": id}, ck, nil); x.code != 200 {
		t.Fatalf("unlink: %d %s", x.code, x.body)
	}
	if got := r.stored()["ana"]; got != 1 || r.inMemory("ana") != 1 {
		t.Fatalf("after unlink: file %d, memory %d", got, r.inMemory("ana"))
	}
	if r.signedIn(sso) {
		t.Fatal("the session the company opened survived the unlink")
	}
	if !r.signedIn(ck) {
		t.Fatal("the passkey session was ended")
	}
}

// ST-1194: the cookie is 32 bytes from crypto/rand (256 bits), and only its
// SHA-256 is kept: the table and the file are keyed by the hash, so a lookup
// compares no secret byte by byte.
func TestSessionTokenEntropy(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	seen := map[string]bool{}
	c := r.enroll(a, "ana")
	for i := 0; i < 16; i++ {
		raw, err := base64.RawURLEncoding.DecodeString(c.Value)
		if err != nil || len(raw) < 32 {
			t.Fatalf("cookie of %d bytes (%v): want at least 32", len(raw), err)
		}
		if seen[c.Value] {
			t.Fatal("the same cookie twice")
		}
		seen[c.Value] = true
		if _, ok := r.srv.sessions[digest(c.Value)]; !ok {
			t.Fatal("the table is not keyed by the hash of the cookie")
		}
		res := r.login(a)
		if res.code != 200 {
			t.Fatalf("login %d", res.code)
		}
		c = res.cookie
	}
}

// ST-1194: requests, sign-outs and a revocation at the same time leave a
// sessions.json that reflects the table (run with -race).
func TestConcurrentSessionWrites(t *testing.T) {
	r := newRig(t, "")
	a := softauthn.New("localhost", origin)
	var cks []*http.Cookie
	cks = append(cks, r.enroll(a, "ana"))
	for i := 0; i < 11; i++ {
		res := r.login(a)
		if res.code != 200 {
			t.Fatalf("login %d", res.code)
		}
		cks = append(cks, res.cookie)
	}
	r.clk.add(2 * sessionTouch) // every first request writes the file
	call := func(method, path string, c *http.Cookie) int {
		var body *bytes.Reader
		if method == http.MethodPost {
			body = bytes.NewReader([]byte("{}"))
		} else {
			body = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, origin+path, body)
		if method == http.MethodPost {
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
		}
		req.AddCookie(c)
		rr := httptest.NewRecorder()
		r.h.ServeHTTP(rr, req)
		return rr.Code
	}
	var wg sync.WaitGroup
	codes := make([]int, len(cks))
	for i, c := range cks {
		wg.Add(1)
		go func(i int, c *http.Cookie) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				_ = call(http.MethodGet, "/api/session", c)
			}
			if i%2 == 1 {
				codes[i] = call(http.MethodPost, "/api/logout", c)
			}
		}(i, c)
	}
	wg.Wait()
	for i := 1; i < len(cks); i += 2 {
		if codes[i] != 200 {
			t.Fatalf("logout %d: %d", i, codes[i])
		}
	}
	if got := r.stored()["ana"]; got != len(cks)/2 {
		t.Fatalf("file holds %d sessions, want %d", got, len(cks)/2)
	}
	n := r.recreate(false)
	for i, c := range cks {
		if want := i%2 == 0; n.signedIn(c) != want {
			t.Fatalf("browser %d: signed in %v after recreation, want %v", i, !want, want)
		}
	}
}
