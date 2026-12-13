// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"golang.org/x/net/html"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

func epStream(t *testing.T, e *Engine) extprocv3.ExternalProcessor_ProcessClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	go func() { _ = Serve(lis, NewExtProc(e)) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = lis.Close() })
	st, err := extprocv3.NewExternalProcessorClient(conn).Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func hmap(h [][2]string) *corev3.HeaderMap {
	m := &corev3.HeaderMap{}
	for _, kv := range h {
		m.Headers = append(m.Headers, &corev3.HeaderValue{Key: kv[0], RawValue: []byte(kv[1])})
	}
	return m
}

func roundTrip(t *testing.T, st extprocv3.ExternalProcessor_ProcessClient, m *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
	t.Helper()
	if err := st.Send(m); err != nil {
		t.Fatal(err)
	}
	r, err := st.Recv()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExtProcInsertsIntoPage(t *testing.T) {
	h := newHarness(t, baseConfig)
	st := epStream(t, h.e)
	r := roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hmap(req("GET", "/app/home", "alice")), EndOfStream: true}}})
	if !proto.Equal(r.GetModeOverride(), ModeWatch) {
		t.Fatalf("mode %v", r.GetModeOverride())
	}
	r = roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hmap(htmlHeaders(len(page)))}}})
	if !proto.Equal(r.GetModeOverride(), ModeInsert) {
		t.Fatalf("mode %v", r.GetModeOverride())
	}
	r = roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte(page), EndOfStream: true}}})
	cr := r.GetResponseBody().GetResponse()
	body := cr.GetBodyMutation().GetBody()
	if !linkRe.Match(body) {
		t.Fatalf("no decoy in %q", body)
	}
	var cl string
	for _, hv := range cr.GetHeaderMutation().GetSetHeaders() {
		if hv.GetHeader().GetKey() == "content-length" {
			cl = string(hv.GetHeader().GetRawValue())
		}
	}
	if cl != strconv.Itoa(len(body)) {
		t.Fatalf("content-length %q for %d bytes", cl, len(body))
	}
}

func TestExtProcJSONUntouchedAndFormStrippedAndDiverted(t *testing.T) {
	h := newHarness(t, baseConfig)
	h.e.SetMode(ModeEnforce)
	st := epStream(t, h.e)
	r := roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hmap(req("GET", "/app/home", "alice")), EndOfStream: true}}})
	if r.GetRequestHeaders() == nil || r.GetImmediateResponse() != nil {
		t.Fatalf("GET must continue to the backend: %v", r)
	}
	r = roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hmap([][2]string{{":status", "200"}, {"content-type", "application/json"}, {"content-length", "2"}})}}})
	if r.GetModeOverride() != nil || r.GetResponseHeaders().GetResponse() != nil {
		t.Fatal("JSON must pass untouched")
	}

	out, _ := h.serve(t, "alice", "/app/home", []byte(page))
	m := fieldRe2.FindSubmatch(out)
	body := url.Values{"email": {"a@example.com"}, string(m[1]): {"1x"}}.Encode()
	st = epStream(t, h.e)
	r = roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hmap(req("POST", "/app/settings", "alice",
			[2]string{"content-type", "application/x-www-form-urlencoded"}, [2]string{"content-length", strconv.Itoa(len(body))}))}}})
	if !proto.Equal(r.GetModeOverride(), ModeForm) {
		t.Fatalf("mode %v", r.GetModeOverride())
	}
	r = roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte(body), EndOfStream: true}}})
	cr := r.GetRequestBody().GetResponse()
	if !cr.GetClearRouteCache() || string(cr.GetBodyMutation().GetBody()) != "email=a%40example.com" {
		t.Fatalf("divert+strip: %v", cr)
	}
	seen := map[string]bool{}
	for _, hv := range cr.GetHeaderMutation().GetSetHeaders() {
		seen[hv.GetHeader().GetKey()] = true
	}
	if !seen[HeaderDivert] || !seen[HeaderDecoy] || !seen["content-length"] {
		t.Fatalf("headers %v", seen)
	}
}

// A typical legitimate page: strict CSP with a nonce, a nonce script, a form with a CSRF token.
const noncePage = `<!doctype html><html><head><meta charset="utf-8"><title>Transferência</title>
<script nonce="r4nd0mN0nce">window.cfg = {api: "/app/api"};</script>
<style nonce="r4nd0mN0nce">.x{color:red}</style></head>
<body><main><form method="post" action="/app/transfer"><input type="hidden" name="csrf_token" value="tok-123">
<input name="amount" value=""><button type="submit">Enviar</button></form></main>
<script nonce="r4nd0mN0nce" src="/app/static/app.js"></script></body></html>`

const strictCSP = "default-src 'self'; script-src 'nonce-r4nd0mN0nce' 'strict-dynamic'; style-src 'nonce-r4nd0mN0nce'; object-src 'none'; base-uri 'none'"

var eventAttr = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)

// pageThrough runs a GET of doc through the ext_proc server and returns the response-headers reply and the
// response-body reply (nil when Envoy would not send the body).
func pageThrough(t *testing.T, e *Engine, respHeaders [][2]string, doc string) (*extprocv3.ProcessingResponse, *extprocv3.ProcessingResponse) {
	t.Helper()
	st := epStream(t, e)
	r := roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hmap(req("GET", "/app/transfer", "alice")), EndOfStream: true}}})
	if !proto.Equal(r.GetModeOverride(), ModeWatch) {
		t.Fatalf("mode %v", r.GetModeOverride())
	}
	rh := roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hmap(respHeaders)}}})
	rb := roundTrip(t, st, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte(doc), EndOfStream: true}}})
	return rh, rb
}

func TestCSPNonceHeaderUntouchedAndNothingExecutable(t *testing.T) {
	h := newHarness(t, baseConfig)
	rh, rb := pageThrough(t, h.e, [][2]string{{":status", "200"}, {"content-type", "text/html; charset=utf-8"},
		{"content-length", strconv.Itoa(len(noncePage))}, {"content-security-policy", strictCSP}}, noncePage)
	if rh.GetResponseHeaders().GetResponse() != nil {
		t.Fatal("response headers must pass as they are")
	}
	cr := rb.GetResponseBody().GetResponse()
	out := string(cr.GetBodyMutation().GetBody())
	if out == "" {
		t.Fatal("nothing inserted")
	}
	for _, hv := range cr.GetHeaderMutation().GetSetHeaders() {
		if k := hv.GetHeader().GetKey(); k == "content-security-policy" || k == "content-security-policy-report-only" {
			t.Fatal("the CSP header must leave byte for byte")
		}
	}
	for _, x := range []string{"<script", "<style", "<link", "<iframe", "<img", "style=", "javascript:"} {
		if strings.Count(strings.ToLower(out), x) != strings.Count(strings.ToLower(noncePage), x) {
			t.Fatalf("inserted %q", x)
		}
	}
	if len(eventAttr.FindAllString(out, -1)) != len(eventAttr.FindAllString(noncePage, -1)) {
		t.Fatal("inserted an event attribute")
	}
	if got := removeInserted(t, []byte(out), h.e.gen.Plan("s:alice", Day(h.now))); string(got) != noncePage {
		t.Fatalf("not append-only:\n%s", got)
	}
}

func TestLegitPageWithoutLengthLeavesIdentical(t *testing.T) {
	h := newHarness(t, baseConfig)
	rh, rb := pageThrough(t, h.e, [][2]string{{":status", "200"}, {"content-type", "text/html; charset=utf-8"},
		{"transfer-encoding", "chunked"}, {"content-security-policy", strictCSP}}, noncePage)
	if rh.GetModeOverride() != nil || rh.GetResponseHeaders().GetResponse() != nil {
		t.Fatal("a page without Content-Length must not be buffered nor touched")
	}
	if rb.GetResponseBody().GetResponse() != nil {
		t.Fatal("the body must leave identical")
	}
	if ev := h.events("insert.passthrough"); len(ev) != 1 || ev[0]["reason"] != "no-length" {
		t.Fatalf("passthrough not reported: %v", ev)
	}
}

func TestLegitFormStillWorksWithDecoy(t *testing.T) {
	h := newHarness(t, baseConfig)
	_, rb := pageThrough(t, h.e, [][2]string{{":status", "200"}, {"content-type", "text/html; charset=utf-8"},
		{"content-length", strconv.Itoa(len(noncePage))}, {"content-security-policy", strictCSP}}, noncePage)
	out := string(rb.GetResponseBody().GetResponse().GetBodyMutation().GetBody())
	// scripts with the nonce come out byte for byte
	for _, s := range []string{`<script nonce="r4nd0mN0nce">window.cfg = {api: "/app/api"};</script>`,
		`<script nonce="r4nd0mN0nce" src="/app/static/app.js"></script>`, `<style nonce="r4nd0mN0nce">.x{color:red}</style>`} {
		if !strings.Contains(out, s) {
			t.Fatalf("nonce element changed: %s", s)
		}
	}
	// the real fields are all there, with their values; the decoy is one more field, never a real one
	p := formList{}
	parseForms(&p, out)
	if len(p) != 1 {
		t.Fatalf("forms %v", p)
	}
	// every field once: a duplicate real field (two csrf_token) or a decoy that replaced one fails here
	count, f := map[string]int{}, map[string]string{}
	for _, kv := range p[0] {
		count[kv[0]]++
		f[kv[0]] = kv[1]
	}
	var decoyName string
	for k := range count {
		if k != "csrf_token" && k != "amount" {
			if decoyName != "" {
				t.Fatalf("more than one extra field: %v", count)
			}
			decoyName = k
		}
	}
	if decoyName == "" || count["csrf_token"] != 1 || count["amount"] != 1 || count[decoyName] != 1 || len(count) != 3 {
		t.Fatalf("field counts %v", count)
	}
	if f["csrf_token"] != "tok-123" || f["amount"] != "" || (f[decoyName] != "false" && f[decoyName] != "0") {
		t.Fatalf("field values %v", f)
	}
	// the browser submits the form as served: no trip, the backend gets exactly the real fields
	form := url.Values{"csrf_token": {f["csrf_token"]}, "amount": {"10"}, decoyName: {f[decoyName]}}
	_, _, bv := formPost(h, "alice", form)
	back, _ := url.ParseQuery(string(bv.Body))
	if bv.Divert || len(h.events("decoy.tripped")) != 0 || back.Get("csrf_token") != "tok-123" || back.Get("amount") != "10" || back.Has(decoyName) {
		t.Fatalf("form broken: divert=%v body=%q", bv.Divert, bv.Body)
	}
}

type formList [][][2]string // each form's fields as (name, value), in order, duplicates kept

// parseForms reads the POST forms of a document the way a browser would submit them.
func parseForms(p *formList, doc string) {
	z := html.NewTokenizer(strings.NewReader(doc))
	var cur [][2]string
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return
		}
		tok := z.Token()
		switch {
		case tt == html.StartTagToken && tok.Data == "form":
			cur = [][2]string{}
		case tt == html.EndTagToken && tok.Data == "form" && cur != nil:
			*p = append(*p, cur)
			cur = nil
		case (tt == html.StartTagToken || tt == html.SelfClosingTagToken) && tok.Data == "input" && cur != nil:
			var name, val string
			for _, a := range tok.Attr {
				switch a.Key {
				case "name":
					name = a.Val
				case "value":
					val = a.Val
				}
			}
			if name != "" {
				cur = append(cur, [2]string{name, val})
			}
		}
	}
}
