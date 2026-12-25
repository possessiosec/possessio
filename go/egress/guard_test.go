// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

const (
	canA = "pcAAAAAAAAAAAAAAAAAAAAAAAAAA" // owned by alice
	canB = "pcBBBBBBBBBBBBBBBBBBBBBBBBBB" // owned by bob
	canS = "pcSSSSSSSSSSSSSSSSSSSSSSSSSS" // shared by alice and bob
)

const cfgJSON = `{
 "routes": [
  {"id":"conta","prefix":"/conta/","relations":["cross_account","credential_necessity"]},
  {"id":"api","prefix":"/v1/accounts/","relations":["cross_account","credential_necessity","owner_field"],
   "owner_fields":["$.account_id","$.items[*].owner"],"privileged_ok":true},
  {"id":"strict","prefix":"/strict/","relations":["cross_account"]}
 ],
 "session":{"login_path":"/login.php","user_field":"username","cookie":"PHPSESSID","success_location":"index.php","lifetime":"1h"},
 "context":{"issuer":"https://gate.example.com","audience":"legacy"},
 "quarantine":"15m"
}`

const ownersJSON = `{
 "canaries":[{"value":"` + canA + `","owners":["alice"]},{"value":"` + canB + `","owners":["bob"]},
             {"value":"` + canS + `","owners":["alice","bob"]}],
 "aliases":{"alice":["1001"]},
 "privileged":["ops"]
}`

type fakeCtx struct{ claims map[string]any }

func (f fakeCtx) Verify(v []string, method, htu string) (map[string]any, error) {
	if len(v) != 1 || v[0] != "valid" {
		return nil, errors.New("bad")
	}
	if strings.ContainsAny(htu, "?#") || !strings.HasPrefix(htu, "https://app.example.com/") {
		return nil, errors.New("htu")
	}
	c := map[string]any{"checks": "passed"}
	maps.Copy(c, f.claims)
	return c, nil
}

// canaryEnforced: what an operator has after promoting the canary family.
var canaryEnforced = Modes{Canary: ModeEnforce, OwnerField: ModeMonitor}

type harness struct {
	g    *Guard
	now  time.Time
	logs []string
}

func newHarness(t *testing.T, claims map[string]any) *harness {
	t.Helper()
	cfg, err := ParseConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	o, err := ParseOwners([]byte(ownersJSON))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	h.g = New(cfg, o, canaryEnforced, Options{Context: fakeCtx{claims}, Clock: func() time.Time { return h.now },
		Log: func(s string) { h.logs = append(h.logs, s) }, Key: []byte("test-key")})
	return h
}

func req(method, path string, extra ...string) Request {
	r := Request{Headers: [][2]string{{":method", method}, {":path", path}, {":scheme", "https"},
		{":authority", "app.example.com"}, {"x-request-id", "req-1"}}}
	for i := 0; i+1 < len(extra); i += 2 {
		r.Headers = append(r.Headers, [2]string{extra[i], extra[i+1]})
	}
	return r
}

// roundTrip runs request, response headers and body; returns the body verdict (or the first blocking one).
func (h *harness) roundTrip(r Request, ct string, body string) (*Exchange, Verdict) {
	x, v := h.g.Request(r)
	if v.Block {
		return x, v
	}
	if v2 := h.g.ResponseHeaders(x, 200, [][2]string{{"content-type", ct}}); v2.Block {
		return x, v2
	}
	return x, h.g.ResponseBody(x, []byte(body))
}

var alice = map[string]any{"sub": "alice", "device_id": "dev-a"}

func TestCrossAccountCanaryBlocksAndQuarantines(t *testing.T) {
	h := newHarness(t, alice)
	_, v := h.roundTrip(req("GET", "/conta/?id=2", "possessio-context", "valid"), "text/html", "<td>"+canB+"</td>")
	if !v.Block || v.Status != 403 {
		t.Fatalf("bob's canary in alice's response must be blocked: %v", v)
	}
	// the next request of the same device is refused before the backend, on any route
	_, v = h.g.Request(req("GET", "/other", "possessio-context", "valid"))
	if !v.Block || v.Status != 403 {
		t.Fatalf("quarantined device must be refused: %v", v)
	}
	h.now = h.now.Add(16 * time.Minute)
	if _, v = h.g.Request(req("GET", "/other", "possessio-context", "valid")); v.Block {
		t.Fatalf("quarantine must expire: %v", v)
	}
}

func TestOwnAndSharedCanaryPass(t *testing.T) {
	h := newHarness(t, alice)
	for _, body := range []string{"<td>" + canA + "</td>", `{"x":"` + canS + `"}`, "no canary here"} {
		if _, v := h.roundTrip(req("GET", "/conta/?id=1", "possessio-context", "valid"), "text/html", body); v.Block {
			t.Fatalf("own or shared data must pass: %q %v", body, v)
		}
	}
	if len(h.logs) != 0 {
		t.Fatalf("no log for clean responses: %v", h.logs)
	}
}

func TestWholeTokenOnly(t *testing.T) {
	h := newHarness(t, alice)
	// canary glued to more alphanumerics is a different token; separated by punctuation it matches
	if _, v := h.roundTrip(req("GET", "/conta/", "possessio-context", "valid"), "text/html", "x"+canB+"y"); v.Block {
		t.Fatal("embedded value is not the canary token")
	}
	if _, v := h.roundTrip(req("GET", "/conta/", "possessio-context", "valid"), "application/json", `["`+canB+`"]`); !v.Block {
		t.Fatal("JSON-quoted canary must match")
	}
}

func TestNoAnonymousData(t *testing.T) {
	h := newHarness(t, nil)
	_, v := h.roundTrip(req("GET", "/conta/?id=1"), "text/html", canA)
	if !v.Block {
		t.Fatal("account canary without identity must be blocked")
	}
	if h.g.Quarantined() != 0 {
		t.Fatal("no holder to quarantine without identity")
	}
	// a route that does not list credential_necessity lets it through
	h2 := newHarness(t, nil)
	if _, v := h2.roundTrip(req("GET", "/strict/x"), "text/html", canA); v.Block {
		t.Fatal("strict route checks cross_account only")
	}
}

func TestForgedContextHasNoIdentity(t *testing.T) {
	h := newHarness(t, alice)
	x, _ := h.g.Request(req("GET", "/conta/", "possessio-context", "forged", "x-possessio-user", "alice"))
	if x.Identity() != nil {
		t.Fatal("a context that fails verification and plain headers give no identity")
	}
}

func TestOwnerFieldMonitorThenEnforce(t *testing.T) {
	h := newHarness(t, alice)
	body := `{"account_id":"1002","items":[{"owner":"alice"}]}`
	_, v := h.roundTrip(req("GET", "/v1/accounts/1002", "possessio-context", "valid"), "application/json", body)
	if v.Block {
		t.Fatal("owner_field starts in monitor")
	}
	if len(h.logs) != 1 || !strings.Contains(h.logs[0], "relation=owner_field outcome=would_block") {
		t.Fatalf("would-block must be logged: %v", h.logs)
	}
	if h.g.Quarantined() != 0 {
		t.Fatal("monitor quarantines nobody")
	}
	h.g.SwapModes(Modes{Canary: ModeEnforce, OwnerField: ModeEnforce})
	if _, v = h.roundTrip(req("GET", "/v1/accounts/1002", "possessio-context", "valid"), "application/json", body); !v.Block {
		t.Fatal("owner_field in enforce blocks")
	}
	// alias and own subject pass
	h.g.SwapModes(Modes{Canary: ModeEnforce, OwnerField: ModeEnforce})
	h3 := newHarness(t, map[string]any{"sub": "alice"})
	h3.g.SwapModes(Modes{Canary: ModeEnforce, OwnerField: ModeEnforce})
	if _, v = h3.roundTrip(req("GET", "/v1/accounts/1001", "possessio-context", "valid"), "application/json",
		`{"account_id":1001,"items":[{"owner":"alice"}]}`); v.Block {
		t.Fatal("alias 1001 and own subject must pass")
	}
	// non-JSON content type is not read for owner fields
	if _, v = h3.roundTrip(req("GET", "/v1/accounts/1002", "possessio-context", "valid"), "text/plain",
		`{"account_id":"1002"}`); v.Block {
		t.Fatal("owner fields only on JSON")
	}
}

func TestPrivilegedOnlyWhereAllowed(t *testing.T) {
	h := newHarness(t, map[string]any{"sub": "ops"})
	h.g.SwapModes(Modes{Canary: ModeEnforce, OwnerField: ModeEnforce})
	if _, v := h.roundTrip(req("GET", "/v1/accounts/1002", "possessio-context", "valid"), "application/json",
		`{"account_id":"1002","c":"`+canB+`"}`); v.Block {
		t.Fatal("privileged subject is exempt on privileged_ok routes")
	}
	if _, v := h.roundTrip(req("GET", "/conta/", "possessio-context", "valid"), "text/html", canB); !v.Block {
		t.Fatal("privileged is not exempt where privileged_ok is absent")
	}
}

func TestSessionBinding(t *testing.T) {
	h := newHarness(t, nil)
	login := func(user, location string, setCookie string) {
		x, v := h.g.Request(req("POST", "/login.php", "cookie", "PHPSESSID=s1; security=low"))
		if !v.WantRequestBody {
			t.Fatal("login route asks for the request body")
		}
		h.g.RequestBody(x, []byte("username="+user+"&password=x&Login=Login"))
		hdr := [][2]string{{"location", location}}
		if setCookie != "" {
			hdr = append(hdr, [2]string{"set-cookie", setCookie})
		}
		h.g.ResponseHeaders(x, 302, hdr)
	}
	login("gordonb", "login.php", "") // failed login binds nothing
	if x, _ := h.g.Request(req("GET", "/conta/", "cookie", "PHPSESSID=s1")); x.Identity() != nil {
		t.Fatal("failed login must not bind")
	}
	login("gordonb", "index.php", "")
	x, _ := h.g.Request(req("GET", "/conta/", "cookie", "PHPSESSID=s1"))
	if x.Identity() == nil || x.Identity().Subject != "gordonb" || x.Identity().Source != "session" {
		t.Fatalf("successful login binds the session: %+v", x.Identity())
	}
	// a new cookie set by the login response wins
	login("pablo", "/dvwa/index.php", "PHPSESSID=s2; path=/")
	if x, _ = h.g.Request(req("GET", "/conta/", "cookie", "PHPSESSID=s2")); x.Identity() == nil || x.Identity().Subject != "pablo" {
		t.Fatal("cookie from Set-Cookie is bound")
	}
	h.now = h.now.Add(61 * time.Minute)
	if x, _ = h.g.Request(req("GET", "/conta/", "cookie", "PHPSESSID=s2")); x.Identity() != nil {
		t.Fatal("binding expires with the session lifetime")
	}
}

func TestSessionQuarantine(t *testing.T) {
	h := newHarness(t, nil)
	x, _ := h.g.Request(req("POST", "/login.php", "cookie", "PHPSESSID=s1"))
	h.g.RequestBody(x, []byte("username=gordonb&password=abc123"))
	h.g.ResponseHeaders(x, 302, [][2]string{{"location", "index.php"}})
	if _, v := h.roundTrip(req("GET", "/conta/?id=1", "cookie", "PHPSESSID=s1"), "text/html", canA); !v.Block {
		t.Fatal("alice's canary in gordonb's session is blocked")
	}
	if _, v := h.g.Request(req("GET", "/index.php", "cookie", "PHPSESSID=s1")); !v.Block {
		t.Fatal("the session is quarantined")
	}
	if _, v := h.g.Request(req("GET", "/index.php", "cookie", "PHPSESSID=other")); v.Block {
		t.Fatal("anonymous sessions are not affected")
	}
	// a new login of the same account (stolen password) is still in quarantine; another account is not
	for _, c := range []struct {
		user, cookie string
		blocked      bool
	}{{"gordonb", "s9", true}, {"pablo", "s8", false}} {
		x, _ := h.g.Request(req("POST", "/login.php", "cookie", "PHPSESSID="+c.cookie))
		h.g.RequestBody(x, []byte("username="+c.user+"&password=x"))
		h.g.ResponseHeaders(x, 302, [][2]string{{"location", "index.php"}})
		if _, v := h.g.Request(req("GET", "/index.php", "cookie", "PHPSESSID="+c.cookie)); v.Block != c.blocked {
			t.Fatalf("%s after a new login: blocked=%v", c.user, v.Block)
		}
	}
}

func TestUninspectable(t *testing.T) {
	h := newHarness(t, alice)
	x, v := h.g.Request(req("GET", "/conta/", "possessio-context", "valid"))
	if !v.StripAcceptEncoding || !v.WantResponseBody {
		t.Fatal("covered route strips accept-encoding and wants the body")
	}
	if v = h.g.ResponseHeaders(x, 200, [][2]string{{"content-encoding", "gzip"}}); !v.Block {
		t.Fatal("encoded covered response is refused in enforce")
	}
	x, _ = h.g.Request(req("GET", "/conta/", "possessio-context", "valid"))
	if v = h.g.ResponseHeaders(x, 200, [][2]string{{"content-length", "99999999"}}); !v.Block {
		t.Fatal("oversized covered response is refused")
	}
	x, _ = h.g.Request(req("GET", "/conta/", "possessio-context", "valid"))
	h.g.ResponseHeaders(x, 200, nil)
	if v = h.g.ResponseBody(x, make([]byte, DefaultMaxBody+1)); !v.Block {
		t.Fatal("oversized body is refused")
	}
	h.g.SwapModes(Modes{Canary: ModeMonitor, OwnerField: ModeMonitor})
	x, v = h.g.Request(req("GET", "/conta/", "possessio-context", "valid"))
	if v.StripAcceptEncoding || !v.WantResponseBody {
		t.Fatal("observation reads the body and leaves accept-encoding alone (ST-1269)")
	}
	if v = h.g.ResponseHeaders(x, 200, [][2]string{{"content-encoding", "br"}}); v.Block {
		t.Fatal("monitor records and passes")
	}
	// uncovered routes are never asked for bodies
	x, v = h.g.Request(req("GET", "/static/app.js"))
	if v.WantResponseBody || v.StripAcceptEncoding || h.g.ResponseHeaders(x, 200, [][2]string{{"content-encoding", "gzip"}}).Block {
		t.Fatal("uncovered route is untouched")
	}
}

func TestUnreadableRequestFailsClosed(t *testing.T) {
	h := newHarness(t, nil)
	if _, v := h.g.Request(Request{Headers: [][2]string{{":method", "GET"}}}); !v.Block || v.Status != 503 {
		t.Fatal("missing :path must be refused")
	}
	h.g.SwapModes(DefaultModes())
	if _, v := h.g.Request(Request{Headers: [][2]string{{":method", "GET"}}}); v.Block {
		t.Fatal("observation refuses nothing")
	}
}

func TestLogsCarryNoValues(t *testing.T) {
	h := newHarness(t, alice)
	h.roundTrip(req("GET", "/conta/?id=2&secret=q", "possessio-context", "valid"), "text/html", canB)
	all := strings.Join(h.logs, "\n")
	for _, bad := range []string{canB, "bob", "alice", "dev-a", "secret", "id=2"} {
		if strings.Contains(all, bad) {
			t.Fatalf("log leaks %q: %s", bad, all)
		}
	}
	if !strings.Contains(all, `relation=cross_account outcome=blocked tx="req-1" route="conta"`) {
		t.Fatalf("log line format: %s", all)
	}
}

func TestOwnersValidation(t *testing.T) {
	bad := []string{
		`{"canaries":[{"value":"short","owners":["a"]}]}`,
		`{"canaries":[{"value":"pc-AAAAAAAAAAAAAAAAAAAAA","owners":["a"]}]}`,
		`{"canaries":[{"value":"` + canA + `","owners":[]}]}`,
		`{"canaries":[{"value":"` + canA + `","owners":["a"]},{"value":"` + canA + `","owners":["b"]}]}`,
		`{"canaries":[{"value":"` + canA + `","owners":["a","a"]}]}`,
		`{"canaries":[],"unknown":1}`,
	}
	for _, b := range bad {
		if _, err := ParseOwners([]byte(b)); err == nil {
			t.Fatalf("must refuse %s", b)
		}
	}
	c, err := NewCanary()
	if err != nil || !validCanary(c) || len(c) != 28 {
		t.Fatalf("generated canary %q", c)
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []string{
		`{"routes":[]}`,
		`{"routes":[{"id":"a","prefix":"x","relations":["cross_account"]}]}`,
		`{"routes":[{"id":"a","prefix":"/x","relations":["guess"]}]}`,
		`{"routes":[{"id":"a","prefix":"/x","relations":["owner_field"]}]}`,
		`{"routes":[{"id":"a","prefix":"/x","relations":["owner_field"],"owner_fields":["account_id"]}]}`,
		`{"routes":[{"id":"a","prefix":"/x","relations":["cross_account"]},{"id":"a","prefix":"/y","relations":["cross_account"]}]}`,
		`{"routes":[{"id":"a","prefix":"/x","relations":["cross_account"]}],"quarantine":"10s"}`,
		`{"routes":[{"id":"a","prefix":"/x","relations":["cross_account"]}],"max_body":10}`,
		`{"routes":[{"id":"a","prefix":"/x","relations":["cross_account"]}],"session":{"login_path":"/l","user_field":"u","cookie":"c","success_location":"i","lifetime":"48h"}}`,
	}
	for _, b := range bad {
		if _, err := ParseConfig([]byte(b)); err == nil {
			t.Fatalf("must refuse %s", b)
		}
	}
	if _, err := ParseModes([]byte(`{"canary":"off"}`)); err == nil {
		t.Fatal("no off mode")
	}
	m, err := ParseModes([]byte(`{"owner_field":"enforce"}`))
	if err != nil || m.Canary != ModeMonitor || m.OwnerField != ModeEnforce {
		t.Fatalf("modes %+v %v", m, err)
	}
}

func TestTableBounded(t *testing.T) {
	tb := newTable(3)
	now := time.Now()
	for _, k := range []string{"a", "b", "c", "d"} {
		tb.put(k, k, now.Add(time.Hour))
	}
	if _, ok := tb.get("a", now); ok || tb.len() != 3 {
		t.Fatal("oldest evicted first")
	}
}

func BenchmarkFindCanaries(b *testing.B) {
	o, _ := ParseOwners([]byte(ownersJSON))
	body := []byte(strings.Repeat("<tr><td>Nome Sobrenome</td><td>user@example.com</td><td>12345678901</td></tr>\n", 2000))
	b.SetBytes(int64(len(body)))
	for i := 0; i < b.N; i++ {
		o.FindCanaries(body)
	}
}
