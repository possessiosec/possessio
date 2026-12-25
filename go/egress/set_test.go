// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"encoding/binary"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/proto"
)

func put(t *testing.T, dir, app, file, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, app), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, app, file), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const shopJSON = `{"routes":[{"id":"conta","prefix":"/conta/","relations":["cross_account","credential_necessity"]}],
 "session":{"login_path":"/login.php","user_field":"username","cookie":"PHPSESSID","success_location":"index.php"}}`

func prepared(t *testing.T, cfg, app, host string) string {
	t.Helper()
	b, err := Prepare([]byte(cfg), app, "https://gate.internal", "https://"+host)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type setHarness struct {
	*Set
	dir    string
	logs   []string
	events []Event
}

func newSet(t *testing.T) *setHarness {
	t.Helper()
	h := &setHarness{dir: t.TempDir()}
	put(t, h.dir, "shop", FileConfig, prepared(t, shopJSON, "shop", "app.example.com"))
	put(t, h.dir, "shop", FileOwners, ownersJSON)
	var err error
	h.Set, err = OpenSet(h.dir, SetOptions{Log: func(l string) { h.logs = append(h.logs, l) }, Event: func(e Event) { h.events = append(h.events, e) },
		Verifier: func(Context) ContextVerifier { return fakeCtx{alice} }, HoldLimit: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *setHarness) reload(t *testing.T) {
	t.Helper()
	if err := h.Reload(); err != nil {
		t.Fatal(err)
	}
}

func chunk(b string, eos bool) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte(b), EndOfStream: eos}}}
}

// ST-1269, BK-QC13, BK-QC18: a new installation only records, a canary split between two pieces is still seen, and nothing is held.
func TestObservationStreamsAndRecords(t *testing.T) {
	h := newSet(t)
	c := epClientFor(t, NewExtProcFor(h.Pick))
	s := open(t, c)
	s.send(reqHeaders(true, ":path", "/conta/?id=2", "possessio-context", "valid"))
	r := s.send(respHeaders(":status", "200", "content-type", "text/html"))
	if !proto.Equal(r.GetModeOverride(), ModeObserve) {
		t.Fatalf("observation streams the body: %v", r)
	}
	for i, p := range []string{"<td>" + canB[:9], canB[9:] + "</td>"} {
		if r = s.send(chunk(p, i == 1)); r.GetResponseBody() == nil {
			t.Fatalf("every piece goes on: %v", r)
		}
	}
	waitFor(t, func() bool { return h.Status().Apps[0].Counts.WouldBlock["cross_account"] == 1 })
	if e := h.events[0]; e.App != "shop" || e.Outcome != "would_block" || e.Identity != "verified" {
		t.Fatalf("event: %+v", e)
	}
	b, _ := json.Marshal(struct {
		E []Event
		S Status
		L []string
	}{h.events, h.Status(), h.logs})
	for _, bad := range []string{canB, canA, "alice", "bob", "dev-a"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("%q leaves the service: %s", bad, b)
		}
	}
	// the next request of the same device is not refused
	if r = open(t, c).send(reqHeaders(true, ":path", "/conta/", "possessio-context", "valid")); r.GetImmediateResponse() != nil {
		t.Fatal("observation quarantines nobody")
	}
	// legitimate: the subject's own record is counted and gives no event
	s = open(t, c)
	s.send(reqHeaders(true, ":path", "/conta/?id=1", "possessio-context", "valid"))
	s.send(respHeaders(":status", "200", "content-type", "text/html"))
	s.send(chunk(canA, true))
	waitFor(t, func() bool { return h.Status().Apps[0].Counts.Verified == 2 })
	if len(h.events) != 1 {
		t.Fatalf("own data gives no event: %+v", h.events)
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("not reached")
}

// ST-1270, BK-QC15: in observation nothing the service cannot read, hold or keep turns into a refusal.
func TestObservationNeverRefuses(t *testing.T) {
	h := newSet(t)
	c := epClientFor(t, NewExtProcFor(h.Pick))
	big := strings.Repeat("x ", 40<<10) // 80 KiB: over what the edge holds, under max_body
	for name, f := range map[string]func(stream) *extprocv3.ProcessingResponse{
		"encoded": func(s stream) *extprocv3.ProcessingResponse {
			return s.send(respHeaders(":status", "200", "content-encoding", "br"))
		},
		"declared larger than max_body": func(s stream) *extprocv3.ProcessingResponse {
			return s.send(respHeaders(":status", "200", "content-length", "99999999"))
		},
		"larger than the edge holds": func(s stream) *extprocv3.ProcessingResponse {
			s.send(respHeaders(":status", "200"))
			return s.send(chunk(big, true))
		},
		"larger than max_body": func(s stream) *extprocv3.ProcessingResponse {
			s.send(respHeaders(":status", "200"))
			for range 14 {
				if r := s.send(chunk(big, false)); r.GetResponseBody() == nil {
					return r
				}
			}
			return s.send(chunk("", true))
		},
	} {
		s := open(t, c)
		s.send(reqHeaders(true, ":path", "/conta/", "possessio-context", "valid"))
		before := h.Status().Apps[0].Counts.Uninspectable
		if r := f(s); r.GetImmediateResponse() != nil {
			t.Fatalf("%s: refused in observation", name)
		}
		waitFor(t, func() bool { return h.Status().Apps[0].Counts.Uninspectable == before+1 })
	}
}

// A process short of memory leaves the response unread and says so; it neither refuses nor blames the response.
// ST-1275, BK-QC18: many large answers at once spend a fixed budget of memory; past it the answer passes and is counted.
func TestObservationBudget(t *testing.T) {
	h := newSet(t)
	ep := NewExtProcFor(h.Pick)
	ep.inFlight.Store(MaxInFlight)
	s := open(t, epClientFor(t, ep))
	s.send(reqHeaders(true, ":path", "/conta/", "possessio-context", "valid"))
	s.send(respHeaders(":status", "200"))
	if r := s.send(chunk(canB, true)); r.GetResponseBody() == nil {
		t.Fatalf("goes on: %v", r)
	}
	waitFor(t, func() bool { return h.Status().Apps[0].Counts.Skipped == 1 })
	if ep.inFlight.Load() != MaxInFlight {
		t.Fatalf("budget leaked: %d", ep.inFlight.Load()-MaxInFlight)
	}
}

// ST-1271, BK-QC16: a session the guard cannot prove is not reported as an anonymous request.
func TestIdentityIsNamed(t *testing.T) {
	h := newSet(t)
	g := h.Pick(req("GET", "/"))
	for want, r := range map[string]Request{
		"verified":   req("GET", "/conta/", "possessio-context", "valid"),
		"unverified": req("GET", "/conta/", "cookie", "PHPSESSID=from-before"),
		"none":       req("GET", "/conta/"),
	} {
		x, _ := g.Request(r)
		if x.identity() != want {
			t.Fatalf("%s: %s", want, x.identity())
		}
	}
	for want, claims := range map[string]map[string]any{
		"unverified": {"sub": "alice", "checks": "failed"},
		"none":       {"checks": "failed"}, // the gate let an anonymous request go on in monitor
	} {
		g.ctx = fakeCtx{claims}
		if x, _ := g.Request(req("GET", "/conta/", "possessio-context", "valid")); x.Identity() != nil || x.identity() != want {
			t.Fatalf("%v: %s", claims, x.identity())
		}
	}
}

func TestSetPicksByHost(t *testing.T) {
	h := newSet(t)
	at := func(host string) *Guard { return h.Pick(Request{Headers: [][2]string{{":authority", host}}}) }
	if at("App.Example.com:8443") == nil || at("other.example.com") != nil || at("") != nil {
		t.Fatal("host")
	}
	// an unknown host passes untouched, even on a path another application covers
	s := open(t, epClientFor(t, NewExtProcFor(h.Pick)))
	r := s.send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
		Headers: hmap(":method", "GET", ":path", "/conta/", ":authority", "other.example.com")}}})
	if r.GetRequestHeaders() == nil || r.GetRequestHeaders().GetResponse() != nil {
		t.Fatalf("unknown host: %v", r)
	}
	if r = s.send(respHeaders(":status", "200")); r.GetModeOverride() != nil {
		t.Fatalf("unknown host: %v", r)
	}
}

// ST-1272, BK-QC17, BK-QC31: promotion, the way back, and invalid files.
func TestSetReload(t *testing.T) {
	h := newSet(t)
	leak := func() Verdict {
		g := h.Pick(req("GET", "/"))
		x, v := g.Request(req("GET", "/conta/", "possessio-context", "valid"))
		if v.Block {
			return v
		}
		g.ResponseHeaders(x, 200, nil)
		return g.ResponseBody(x, []byte(canB))
	}
	if leak().Block {
		t.Fatal("starts in observation")
	}
	put(t, h.dir, "shop", FileModes, `{"canary":"enforce"}`)
	h.reload(t)
	if !leak().Block {
		t.Fatal("promoted: blocks")
	}
	since := h.Status().Apps[0].Since
	// an invalid file keeps what is in force, still in enforce
	put(t, h.dir, "shop", FileModes, `{"canary":"off"}`)
	h.reload(t)
	if a := h.Status().Apps[0]; a.Alarm == "" || a.Canary != ModeEnforce || a.Since != since {
		t.Fatalf("invalid mode file: %+v", a)
	}
	put(t, h.dir, "shop", FileModes, `{"canary":"monitor"}`)
	h.reload(t)
	if a := h.Status().Apps[0]; a.Alarm != "" || a.Canary != ModeMonitor {
		t.Fatalf("alarm clears: %+v", a)
	}
	if v := leak(); v.Block {
		t.Fatal("back to observation: the quarantine from before no longer refuses")
	}
	// new routes keep who is logged in
	g := h.Pick(req("GET", "/"))
	g.sessions.put(g.mac("s1"), "alice", time.Now().Add(time.Hour))
	put(t, h.dir, "shop", FileConfig, strings.Replace(prepared(t, shopJSON, "shop", "app.example.com"), "/conta/", "/perfil/", 1))
	h.reload(t)
	g2 := h.Pick(req("GET", "/"))
	if x, _ := g2.Request(req("GET", "/perfil/", "cookie", "PHPSESSID=s1")); g2 == g || x.Identity() == nil || x.Route() != "conta" {
		t.Fatal("a new version of the routes keeps the sessions")
	}
	// a second application may not take the same host
	put(t, h.dir, "zeta", FileConfig, prepared(t, shopJSON, "zeta", "app.example.com"))
	h.reload(t)
	if st := h.Status(); len(st.Apps) != 2 || st.Apps[1].Alarm == "" || h.Pick(req("GET", "/")) != g2 {
		t.Fatalf("host taken twice: %+v", st)
	}
	for _, d := range []string{"shop", "zeta"} {
		if err := os.RemoveAll(filepath.Join(h.dir, d)); err != nil {
			t.Fatal(err)
		}
	}
	h.reload(t)
	if len(h.Status().Apps) != 0 || h.Pick(req("GET", "/")) != nil {
		t.Fatal("removed")
	}
}

func TestOpenSetInvalid(t *testing.T) {
	for name, c := range map[string]struct {
		mode string
		ok   bool
	}{"observation starts with an alarm": {`{"canary":"monitor"}`, true}, "enforce does not start": {`{"canary":"enforce"}`, false},
		"unreadable mode does not start": {`{`, false}} {
		d := t.TempDir()
		put(t, d, "shop", FileConfig, `{"routes":[]}`)
		put(t, d, "shop", FileModes, c.mode)
		s, err := OpenSet(d, SetOptions{})
		if (err == nil) != c.ok || (c.ok && s.Status().Apps[0].Alarm == "") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPrepare(t *testing.T) {
	out := prepared(t, shopJSON, "shop", "app.example.com")
	var c Config
	if err := json.Unmarshal([]byte(out), &c); err != nil || c.Context == nil || c.Context.Audience != "shop" || c.Context.Origin != "https://app.example.com" {
		t.Fatalf("%v %s", err, out)
	}
	for name, a := range map[string][3]string{"app": {shopJSON, "../x", "https://a.example.com"}, "origin": {shopJSON, "shop", "http://a.example.com"},
		"routes": {`{"routes":[]}`, "shop", "https://a.example.com"}, "no origin": {shopJSON, "shop", ""}} {
		if _, err := Prepare([]byte(a[0]), a[1], "https://gate.internal", a[2]); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The cost of one covered response in observation, with the streams of a loopback gRPC connection out of the way.
func BenchmarkObserve(b *testing.B) {
	cfg, _ := ParseConfig([]byte(cfgJSON))
	o, _ := ParseOwners([]byte(ownersJSON))
	for name, body := range map[string][]byte{"html16k": []byte(strings.Repeat("<td>row value 1234</td>\n", 683) + canA),
		"json16k": []byte(`{"account_id":"alice","items":[` + strings.Repeat(`{"owner":"alice","v":1},`, 680) + `{"owner":"alice"}]}`)} {
		b.Run(name, func(b *testing.B) {
			g := New(cfg, o, DefaultModes(), Options{Context: fakeCtx{alice}, Log: func(string) {}})
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				x, _ := g.Request(req("GET", "/v1/accounts/1", "possessio-context", "valid"))
				g.ResponseHeaders(x, 200, [][2]string{{"content-type", "application/json"}})
				g.ResponseBody(x, body)
			}
		})
	}
}

const testKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

type stateHarness struct {
	conf, state, key string
	install          []byte // the internal CA of the installation
	now              time.Time
	logs             []string
}

func newState(t *testing.T) *stateHarness {
	t.Helper()
	h := &stateHarness{conf: t.TempDir(), state: t.TempDir(), key: filepath.Join(t.TempDir(), "state.key"),
		install: []byte("CA of installation A"), now: time.Now()}
	put(t, h.conf, "shop", FileConfig, prepared(t, shopJSON, "shop", "app.example.com"))
	put(t, h.conf, "shop", FileOwners, ownersJSON)
	h.setKey(t, testKey)
	return h
}

func (h *stateHarness) setKey(t *testing.T, k string) {
	t.Helper()
	if err := os.WriteFile(h.key, []byte(k+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// start is the service starting again.
func (h *stateHarness) start(t *testing.T) *Set {
	t.Helper()
	st, err := OpenState(h.state, h.key, h.install)
	if err != nil {
		t.Fatal(err)
	}
	h.logs = nil
	s, err := OpenSet(h.conf, SetOptions{Log: func(l string) { h.logs = append(h.logs, l) }, Clock: func() time.Time { return h.now }, State: st})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *stateHarness) login(t *testing.T, s *Set, user, cookie string) {
	t.Helper()
	g := s.Pick(to("POST", "/login.php"))
	x, _ := g.Request(to("POST", "/login.php"))
	g.RequestBody(x, []byte("username="+user+"&password=x"))
	g.ResponseHeaders(x, 302, [][2]string{{"location", "index.php"}, {"set-cookie", "PHPSESSID=" + cookie + "; HttpOnly"}})
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
}

func (h *stateHarness) who(s *Set, cookie string) string {
	r := to("GET", "/conta/", [2]string{"cookie", "PHPSESSID=" + cookie})
	x, _ := s.Pick(r).Request(r)
	if x.Identity() == nil {
		return x.identity()
	}
	return x.Identity().Subject
}

func to(method, path string, more ...[2]string) Request {
	return Request{Headers: append([][2]string{{":authority", "app.example.com"}, {":method", method}, {":path", path}}, more...)}
}

// BK-QC19: who logged in is still known after a restart, until the deadline of that login and no later.
func TestLoginsSurviveARestart(t *testing.T) {
	h := newState(t)
	s := h.start(t)
	h.login(t, s, "alice", "cookie-a")
	h.now = h.now.Add(time.Hour)
	s = h.start(t)
	if w := h.who(s, "cookie-a"); w != "alice" {
		t.Fatalf("after the restart: %s", w)
	}
	if w := h.who(s, "made-up"); w != "unverified" {
		t.Fatalf("a cookie nobody logged in with: %s", w)
	}
	h.now = h.now.Add(DefaultLifetime - time.Hour + time.Second) // the restart does not extend the login
	if w := h.who(h.start(t), "cookie-a"); w != "unverified" {
		t.Fatalf("past the deadline: %s", w)
	}
}

// ST-1276: expired logins leave the disk without a new login, and a shorter lifetime applies to those already kept.
func TestLoginsLeaveTheDisk(t *testing.T) {
	h := newState(t)
	s := h.start(t)
	h.login(t, s, "alice", "cookie-a")
	file := filepath.Join(h.state, "shop.state")
	full, _ := os.Stat(file)
	h.now = h.now.Add(DefaultLifetime + time.Second)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(file); err != nil || st.Size() >= full.Size() || st.Mode().Perm() != 0o600 {
		t.Fatalf("expired login still on disk, or permissions: %v %v", st, err)
	}
	h.login(t, s, "bob", "cookie-b")
	put(t, h.conf, "shop", FileConfig, strings.Replace(prepared(t, shopJSON, "shop", "app.example.com"), `"success_location"`, `"lifetime": "10m", "success_location"`, 1))
	s = h.start(t)
	h.now = h.now.Add(11 * time.Minute)
	if w := h.who(s, "cookie-b"); w != "unverified" {
		t.Fatalf("shorter lifetime ignored: %s", w)
	}
	if err := os.RemoveAll(filepath.Join(h.conf, "shop")); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("the file of a removed application stayed")
	}
}

// ST-1276, ST-1277, ST-1278: the file shows neither the cookie nor the user; altered, moved to another application or sealed
// with another key, it is refused whole, the service starts, and nobody is taken for someone else.
func TestStateFileIsSealed(t *testing.T) {
	h := newState(t)
	put(t, h.conf, "bank", FileConfig, prepared(t, shopJSON, "bank", "bank.example.com"))
	h.login(t, h.start(t), "alice", "cookie-a")
	file := filepath.Join(h.state, "shop.state")
	good, err := os.ReadFile(filepath.Clean(file))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(good), "alice") || strings.Contains(string(good), "cookie-a") {
		t.Fatal("user or cookie in clear")
	}
	flip := append([]byte{}, good...)
	flip[len(flip)-20] ^= 1
	for name, b := range map[string][]byte{"altered": flip, "cut": good[:len(good)-1], "empty": {}, "garbage": []byte(strings.Repeat("x", 200))} {
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if w := h.who(h.start(t), "cookie-a"); w != "unverified" || !strings.Contains(strings.Join(h.logs, "\n"), "ALARM app=shop logins") {
			t.Fatalf("%s: %s %v", name, w, h.logs)
		}
	}
	dir, err := os.OpenRoot(h.state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.WriteFile("bank.state", good, 0o600); err != nil {
		t.Fatal(err)
	}
	h.start(t)
	if !strings.Contains(strings.Join(h.logs, "\n"), "ALARM app=bank logins") {
		t.Fatal("the file of one application was accepted for another")
	}
	if err := dir.WriteFile("shop.state", good, 0o600); err != nil {
		t.Fatal(err)
	}
	h.setKey(t, strings.Repeat("ab", 32))
	if w := h.who(h.start(t), "cookie-a"); w != "unverified" {
		t.Fatalf("another key: %s", w)
	}
	for _, k := range []string{"", "abcd", strings.Repeat("zz", 32)} {
		h.setKey(t, k)
		if _, err := OpenState(h.state, h.key, h.install); err == nil {
			t.Fatalf("key %q accepted", k)
		}
	}
}

// ST-1277, ST-1278: the file and its key, copied to another installation (another internal CA), do not open there:
// alarm, nobody known. Without the key nothing is kept and the guard still runs.
func TestStateFileOfAnotherInstallation(t *testing.T) {
	h := newState(t)
	h.login(t, h.start(t), "alice", "cookie-a")
	if w := h.who(h.start(t), "cookie-a"); w != "alice" {
		t.Fatalf("same installation: %s", w)
	}
	h.install = []byte("CA of installation B")
	if w := h.who(h.start(t), "cookie-a"); w != "unverified" || !strings.Contains(strings.Join(h.logs, "\n"), "ALARM app=shop logins") {
		t.Fatalf("another installation: %s %v", w, h.logs)
	}
	if err := os.Remove(h.key); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenState(h.state, h.key, h.install); err == nil {
		t.Fatal("a missing key is accepted")
	}
	s, err := OpenSet(h.conf, SetOptions{Clock: func() time.Time { return h.now }})
	if err != nil || h.who(s, "cookie-a") != "unverified" || s.Save() != nil {
		t.Fatalf("without the key the guard runs and keeps nothing: %v", err)
	}
}

// ST-1277: a key the group or others can read is refused (the containers share a group).
func TestStateKeyMode(t *testing.T) {
	for m, ok := range map[fs.FileMode]bool{0o600: true, 0o400: true, 0o640: false, 0o604: false, 0o440: false, 0o644: false} {
		if privateMode(m) != ok {
			t.Errorf("%o: %v", m, !ok)
		}
	}
}

func FuzzRestore(f *testing.F) {
	t := newTable(10)
	t.put("k", "alice", time.Unix(2000000000, 0))
	f.Add(t.dump(nil))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0x0f})
	f.Fuzz(func(_ *testing.T, b []byte) {
		_ = newTable(10).restore(b, time.Unix(0, 0), time.Unix(1<<40, 0))
	})
}

// The largest table a service can have, written and read back.
func BenchmarkState(b *testing.B) {
	key := filepath.Join(b.TempDir(), "k")
	if err := os.WriteFile(key, []byte(testKey), 0o600); err != nil {
		b.Fatal(err)
	}
	st, err := OpenState(b.TempDir(), key, nil)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	g := New(&Config{}, nil, DefaultModes(), Options{})
	t := newTable(MaxSessions)
	for i := range MaxSessions {
		t.put(g.mac(strconv.Itoa(i)), "cliente"+strconv.Itoa(i)+"@example.com", now.Add(time.Hour))
	}
	b.Run("save", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := st.save("shop", t); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("load", func(b *testing.B) {
		for b.Loop() {
			if err := st.load("shop", newTable(MaxSessions), now, now.Add(time.Hour)); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// TestStateEntryBounds feeds restore entries at and past each bound: the size of a field, the end of
// the buffer and the deadline. Past a bound the whole file is refused; at the bound it is read.
func TestStateEntryBounds(t *testing.T) {
	now := time.Unix(1_000, 0)
	limit := now.Add(time.Hour)
	entry := func(sec uint64, size uint64, key, value string) []byte {
		b := binary.BigEndian.AppendUint64(nil, sec)
		b = binary.AppendUvarint(b, size)
		b = append(b, key...)
		b = binary.AppendUvarint(b, uint64(len(value)))
		return append(b, value...)
	}
	long := strings.Repeat("u", maxUser+1)
	exact := strings.Repeat("u", maxUser)
	for _, c := range []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"at maxUser", entry(2_000, maxUser, exact, "v"), true},
		{"past maxUser", entry(2_000, maxUser+1, long, "v"), false},
		{"length past the end", entry(2_000, 5, "abc", "v")[:8+1+3], false},
		{"length claims more than is left", entry(2_000, 4, "abc", ""), false},
		{"deadline at the bound", entry(maxSeconds, 1, "k", "v"), true},
		{"deadline past the bound", entry(maxSeconds+1, 1, "k", "v"), false},
		{"huge length", entry(2_000, 1<<63, "k", "v"), false},
	} {
		tb := newTable(10)
		err := tb.restore(c.b, now, limit)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want accepted %v", c.name, err, c.ok)
		}
		if !c.ok && tb.len() != 0 {
			t.Errorf("%s: %d entries kept from a refused file", c.name, tb.len())
		}
	}
	if got := unixSeconds(time.Unix(-5, 0)); got != 0 {
		t.Errorf("a deadline before 1970 is written as %d", got)
	}
	if got := unixSeconds(time.Unix(7, 0)); got != 7 {
		t.Errorf("a deadline is written as %d, want 7", got)
	}
}

// ST-1281: a refused file is kept as APP.state.recusado, byte for byte, and the next save does not overwrite it. It
// leaves the disk with its application.
func TestRefusedStateFileIsKept(t *testing.T) {
	h := newState(t)
	h.login(t, h.start(t), "alice", "cookie-a")
	dir, err := os.OpenRoot(h.state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	good, err := dir.ReadFile("shop.state")
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte{}, good...)
	bad[len(bad)-20] ^= 1
	if err := dir.WriteFile("shop.state", bad, 0o600); err != nil {
		t.Fatal(err)
	}
	s := h.start(t)
	if !strings.Contains(strings.Join(h.logs, "\n"), "kept as shop.state.recusado") {
		t.Fatalf("the alarm names the evidence: %v", h.logs)
	}
	h.login(t, s, "bob", "cookie-b")
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	kept, err := dir.ReadFile("shop.state.recusado")
	if err != nil || string(kept) != string(bad) {
		t.Fatalf("the refused file is kept byte for byte: %v", err)
	}
	if now, err := dir.ReadFile("shop.state"); err != nil || string(now) == string(bad) {
		t.Fatalf("a new file is written beside it: %v", err)
	}
	st, err := OpenState(h.state, h.key, h.install)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.prune(map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"shop.state", "shop.state.recusado"} {
		if _, err := dir.Stat(f); err == nil {
			t.Fatalf("%s stays after its application left", f)
		}
	}
}
