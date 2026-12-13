// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const baseConfig = `{
  "routes": [{"id": "app", "prefix": "/app/"}, {"id": "cdn", "prefix": "/app/static/", "shared_cache": true}],
  "decoy_prefix": "/app/",
  "real_paths": ["/app/admin/"],
  "real_fields": ["csrf"],
  "subject": {"cookie": "SID", "cert_header": "possessio-l7-cert"},
  "exceptions": [{"cidr": "203.0.113.0/24", "owner": "pentest-2026", "until": "2030-01-01T00:00:00Z"}]
}`

type harness struct {
	e    *Engine
	now  time.Time
	mu   sync.Mutex
	logs []map[string]any
}

func newHarness(t *testing.T, cfgJSON string) *harness {
	t.Helper()
	cfg, err := ParseConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := NewKeyring(key(7))
	h := &harness{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	h.e = New(cfg, k, Options{Clock: func() time.Time { return h.now }, Log: func(s string) {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatalf("log line is not JSON: %s", s)
		}
		h.mu.Lock()
		h.logs = append(h.logs, m)
		h.mu.Unlock()
	}})
	return h
}

func (h *harness) events(name string) []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]any
	for _, m := range h.logs {
		if m["event"] == name {
			out = append(out, m)
		}
	}
	return out
}

func req(method, path, cookie string, extra ...[2]string) [][2]string {
	h := [][2]string{{":method", method}, {":path", path}, {":authority", "app.example.com"}, {"x-forwarded-for", "198.51.100.7"}}
	if cookie != "" {
		h = append(h, [2]string{"cookie", "theme=dark; SID=" + cookie})
	}
	return append(h, extra...)
}

func htmlHeaders(n int, extra ...[2]string) [][2]string {
	return append([][2]string{{":status", "200"}, {"content-type", "text/html; charset=utf-8"},
		{"content-length", strconv.Itoa(n)}}, extra...)
}

// serve runs one GET through the engine and returns the page the client gets.
func (h *harness) serve(t *testing.T, cookie, path string, body []byte, extra ...[2]string) ([]byte, Response) {
	t.Helper()
	x, v := h.e.Request(req("GET", path, cookie))
	if !v.WatchResponse {
		return body, Response{}
	}
	if r := h.e.ResponseHeaders(x, 200, htmlHeaders(len(body), extra...)); !r.Buffer {
		return body, r
	}
	r := h.e.ResponseBody(x, body)
	if r.Body == nil {
		return body, r
	}
	return r.Body, r
}

var (
	linkRe   = regexp.MustCompile(`<a href="([^"]+)" hidden aria-hidden="true" tabindex="-1"`)
	fieldRe2 = regexp.MustCompile(`<input type="hidden" name="([a-z_]+)" value="([a-z0-9]+)">`)
	credRe   = regexp.MustCompile(`: ([a-z]+_[a-z2-7]{26}) -->`)
	cmtRe    = regexp.MustCompile(`<!-- [^>]*?(/app/[a-z/-]+/[a-z2-7]{26}) -->`)
)

func TestGETPageGetsDecoysAndHeaders(t *testing.T) {
	h := newHarness(t, baseConfig)
	out, r := h.serve(t, "alice", "/app/home", []byte(page), [2]string{"etag", `"v1"`}, [2]string{"cache-control", "public, max-age=60, s-maxage=600"})
	if bytes.Equal(out, []byte(page)) {
		t.Fatalf("nothing inserted: %v", h.logs)
	}
	got := map[string]string{}
	for _, kv := range r.SetHeaders {
		got[kv[0]] = kv[1]
	}
	if got["content-length"] != strconv.Itoa(len(out)) || got["etag"] != `W/"v1"` || got["cache-control"] != "private, max-age=60" {
		t.Fatalf("headers %v", got)
	}
	if !linkRe.Match(out) || !fieldRe2.Match(out) || !credRe.Match(out) || !cmtRe.Match(out) {
		t.Fatalf("decoys missing:\n%s", out)
	}
	if m := linkRe.FindSubmatch(out); strings.HasPrefix(string(m[1]), "/app/admin/") {
		t.Fatal("decoy under a real path (BK-Y25)")
	}
	// a different subject gets different decoys
	other, _ := h.serve(t, "bob", "/app/home", []byte(page))
	if string(linkRe.FindSubmatch(other)[1]) == string(linkRe.FindSubmatch(out)[1]) {
		t.Fatal("decoys must vary per subject")
	}
}

func TestNeverTouched(t *testing.T) {
	h := newHarness(t, baseConfig)
	// no subject: not behind the gate (BK-Y28)
	if _, v := h.e.Request(req("GET", "/app/home", "")); v.WatchResponse {
		t.Fatal("watched a page without a subject")
	}
	// route not listed, shared-cache route, JSON accept
	for _, r := range [][][2]string{req("GET", "/other", "alice"), req("GET", "/app/static/x.html", "alice"),
		req("GET", "/app/home", "alice", [2]string{"accept", "application/json"})} {
		if _, v := h.e.Request(r); v.WatchResponse {
			t.Fatalf("watched %v", r)
		}
	}
	// JSON and non-200 responses are not buffered and not reported
	x, _ := h.e.Request(req("GET", "/app/api", "alice"))
	for _, hh := range [][][2]string{{{"content-type", "application/json"}, {"content-length", "2"}}, {{"content-type", "text/html"}, {"content-length", "2"}}} {
		status := 200
		if hh[0][1] == "text/html" {
			status = 304
		}
		if r := h.e.ResponseHeaders(x, status, hh); r.Buffer {
			t.Fatalf("buffered %v", hh)
		}
	}
	if len(h.events("insert.passthrough")) != 0 {
		t.Fatal("non-HTML responses must not even be reported")
	}
}

func TestPassthroughReasons(t *testing.T) {
	h := newHarness(t, baseConfig)
	for reason, extra := range map[string][][2]string{
		"encoding":     {{"content-encoding", "br"}},
		"no-transform": {{"cache-control", "no-transform"}},
		"integrity":    {{"content-digest", "sha-256=:x:"}},
	} {
		out, _ := h.serve(t, "alice", "/app/home", []byte(page), extra...)
		if !bytes.Equal(out, []byte(page)) {
			t.Fatalf("%s: body changed", reason)
		}
		ev := h.events("insert.passthrough")
		if len(ev) == 0 || ev[len(ev)-1]["reason"] != reason {
			t.Fatalf("%s: events %v", reason, ev)
		}
	}
	x, _ := h.e.Request(req("GET", "/app/home", "alice"))
	if r := h.e.ResponseHeaders(x, 200, [][2]string{{"content-type", "text/html; charset=utf-16"}, {"content-length", "10"}}); r.Buffer {
		t.Fatal("utf-16 buffered")
	}
	if r := h.e.ResponseHeaders(x, 200, [][2]string{{"content-type", "text/html"}}); r.Buffer {
		t.Fatal("unknown length buffered")
	}
}

func TestGzipRoundTrip(t *testing.T) {
	h := newHarness(t, baseConfig)
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(page))
	_ = w.Close()
	out, _ := h.serve(t, "alice", "/app/home", b.Bytes(), [2]string{"content-encoding", "gzip"})
	r, err := gzip.NewReader(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := io.ReadAll(r)
	if !linkRe.Match(doc) {
		t.Fatal("gzip page has no decoy")
	}
}

func formPost(h *harness, cookie string, form url.Values, extra ...[2]string) (*Exchange, Verdict, Verdict) {
	body := form.Encode()
	hh := req("POST", "/app/settings", cookie, append([][2]string{{"content-type", "application/x-www-form-urlencoded"},
		{"content-length", strconv.Itoa(len(body))}}, extra...)...)
	x, v := h.e.Request(hh)
	return x, v, h.e.RequestBody(x, []byte(body))
}

func TestBenignResubmitDoesNotTripAndFieldIsStripped(t *testing.T) {
	h := newHarness(t, baseConfig)
	out, _ := h.serve(t, "alice", "/app/home", []byte(page))
	m := fieldRe2.FindSubmatch(out)
	form := url.Values{"email": {"a@example.com"}, "csrf": {"1"}, string(m[1]): {string(m[2])}}
	_, v, bv := formPost(h, "alice", form)
	if !v.WantBody {
		t.Fatal("form body not requested")
	}
	if len(h.events("decoy.tripped")) != 0 || bv.Divert {
		t.Fatal("resubmitting the original value must not trip (BK-Y24)")
	}
	back, _ := url.ParseQuery(string(bv.Body))
	if back.Has(string(m[1])) || back.Get("email") != "a@example.com" || back.Get("csrf") != "1" {
		t.Fatalf("decoy field must be removed and the rest kept (BK-Y17): %q", bv.Body)
	}
}

func TestFlippedFieldTripsObserveThenEnforce(t *testing.T) {
	h := newHarness(t, baseConfig)
	h.e.SetMode(ModeObserve)
	out, _ := h.serve(t, "alice", "/app/home", []byte(page))
	m := fieldRe2.FindSubmatch(out)
	form := url.Values{"email": {"a@example.com"}, string(m[1]): {"true"}}
	_, _, bv := formPost(h, "alice", form)
	if bv.Divert || len(h.events("decoy.tripped")) != 1 || h.events("decoy.tripped")[0]["action"] != "observe" {
		t.Fatalf("observe: divert=%v events=%v", bv.Divert, h.events("decoy.tripped"))
	}
	if bv.Body == nil || strings.Contains(string(bv.Body), string(m[1])) {
		t.Fatal("field must be stripped in observe mode too")
	}
	h.e.SetMode(ModeEnforce)
	_, _, bv = formPost(h, "alice", form)
	if !bv.Divert || bv.SetHeaders[0][0] != HeaderDivert || bv.SetHeaders[1][1] != "field;same=1" {
		t.Fatalf("enforce: %+v", bv)
	}
	// the subject stays marked: its next plain request goes to the zone too
	if _, v := h.e.Request(req("GET", "/app/home", "alice")); !v.Divert {
		t.Fatal("marked session not diverted")
	}
	// and so does its address, with another session (BK-Y26)
	if _, v := h.e.Request(req("GET", "/app/home", "carol")); !v.Divert {
		t.Fatal("marked address not diverted")
	}
	h.now = h.now.Add(2 * time.Hour)
	if _, v := h.e.Request(req("GET", "/app/home", "alice")); v.Divert {
		t.Fatal("mark must expire")
	}
}

func TestLinkCommentAndCredentialTrip(t *testing.T) {
	h := newHarness(t, baseConfig)
	h.e.SetMode(ModeEnforce)
	out, _ := h.serve(t, "alice", "/app/home", []byte(page))
	link := string(linkRe.FindSubmatch(out)[1])
	cmt := string(cmtRe.FindSubmatch(out)[1])
	cred := string(credRe.FindSubmatch(out)[1])

	// the victim's link used by someone else: a leaked or relayed page
	if _, v := h.e.Request(req("GET", link, "mallory")); !v.Divert || v.SetHeaders[1][1] != "link;same=0" {
		t.Fatalf("link: %+v", v)
	}
	if _, v := h.e.Request(req("GET", cmt+"?x=1", "alice")); !v.Divert || v.SetHeaders[1][1] != "comment;same=1" {
		t.Fatalf("comment: %+v", v)
	}
	if _, v := h.e.Request(req("GET", "/app/api/me", "dave", [2]string{"authorization", "Bearer " + strings.ToUpper(cred)},
		[2]string{"x-forwarded-for", "192.0.2.9"})); !v.Divert || v.SetHeaders[1][1] != "credential;same=0" {
		t.Fatalf("credential: %+v", v)
	}
	ev := h.events("decoy.tripped")
	if len(ev) != 3 {
		t.Fatalf("events %v", ev)
	}
	for _, e := range ev {
		if s, _ := e["subject"].(string); len(s) != 10 || strings.Contains(s, "mallory") {
			t.Fatalf("subject must go out only as a tag: %v", e)
		}
	}
}

func TestExceptionAndOffAndAge(t *testing.T) {
	h := newHarness(t, baseConfig)
	h.e.SetMode(ModeEnforce)
	out, _ := h.serve(t, "alice", "/app/home", []byte(page))
	link := string(linkRe.FindSubmatch(out)[1])
	if _, v := h.e.Request(req("GET", link, "pt", [2]string{"x-forwarded-for", "203.0.113.5"})); v.Divert {
		t.Fatal("exception list must only log (BK-Y27)")
	}
	if ev := h.events("decoy.tripped"); len(ev) != 1 || ev[0]["action"] != "exception" {
		t.Fatalf("events %v", ev)
	}
	h.now = h.now.Add(31 * 24 * time.Hour)
	if _, v := h.e.Request(req("GET", link, "zed", [2]string{"x-forwarded-for", "192.0.2.50"})); v.Divert {
		t.Fatal("a token older than token_days must not trip")
	}
	h.e.SetMode(ModeOff)
	x, v := h.e.Request(req("GET", "/app/home", "alice"))
	if v.WatchResponse || v.Divert || h.e.ResponseBody(x, []byte(page)).Body != nil {
		t.Fatal("off must do nothing")
	}
}

func TestConfigValidation(t *testing.T) {
	for name, c := range map[string]string{
		"no routes":     `{"subject":{"cookie":"SID"}}`,
		"no subject":    `{"routes":[{"id":"a","prefix":"/"}]}`,
		"bad mode":      `{"mode":"loud","routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"}}`,
		"unknown field": `{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"},"x":1}`,
		"bad word":      `{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"},"vocabulary":{"fields":["a\"b"]}}`,
		"exception":     `{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"},"exceptions":[{"cidr":"10.0.0.0/8"}]}`,
		"prefix":        `{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"},"decoy_prefix":"/x"}`,
		"duplicate":     `{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"},"mode":"off","mode":"enforce"}`,
		"trailing data": `{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"}} {}`,
		"wrong type":    `{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"},"token_days":"30"}`,
		"unknown inner": `{"routes":[{"id":"a","prefix":"/","x":1}],"subject":{"cookie":"SID"}}`,
		"bad until":     `{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"},"exceptions":[{"cidr":"10.0.0.0/8","owner":"o","until":"amanhã"}]}`,
	} {
		if _, err := ParseConfig([]byte(c)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c, err := ParseConfig([]byte(`{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"}}`))
	if off, err := ParseConfig([]byte(`{"routes":[{"id":"a","prefix":"/"}],"subject":{"cookie":"SID"},"mark_address":false}`)); err != nil || *off.MarkAddress {
		t.Fatalf("mark_address false must be kept: %v", err)
	}
	if m, err := ParseMode([]byte(`{"mode":"observe"}`)); err != nil || m != ModeObserve {
		t.Fatalf("mode file: %v %v", m, err)
	}
	for _, bad := range []string{`{"mode":"loud"}`, `{"mode":"off","mode":"enforce"}`, `{"mode":"off","x":1}`} {
		if _, err := ParseMode([]byte(bad)); err == nil {
			t.Fatalf("mode file %s accepted", bad)
		}
	}
	if err != nil || c.Mode != ModeEnforce || !*c.MarkAddress || c.TokenDays != 30 {
		t.Fatalf("defaults: %+v %v", c, err)
	}
}

func TestRealFieldNamesNeverBecomeDecoys(t *testing.T) {
	h := newHarness(t, baseConfig)
	out, _ := h.serve(t, "alice", "/app/home", []byte(page))
	name := string(fieldRe2.FindSubmatch(out)[1])
	// the backend starts using that name in a form: it is learned and leaves the decoy set
	doc := strings.Replace(page, `name="email"`, `name="`+name+`"`, 1)
	h.serve(t, "alice", "/app/home", []byte(doc))
	_, _, bv := formPost(h, "alice", url.Values{name: {"yes"}})
	if len(h.events("decoy.tripped")) != 0 || bv.Body != nil {
		t.Fatal("a real field name tripped or was stripped")
	}
}
