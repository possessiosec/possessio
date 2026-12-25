// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// ST-1269, BK-QC13, BK-QC15, BK-QC18: in observation the customer gets, byte for byte, the answer they would get with
// the guard off. The edge below applies what the service answers the way Envoy does (header and body mutations,
// immediate responses), and the backend compresses when asked, so a request mutation shows in the answer too.

type answer struct {
	headers [][2]string // ":status" first
	chunks  []string
}

// backend answers a request: gzip when the request accepts it, like most application servers.
func backend(body ...string) func([][2]string) answer {
	return func(req [][2]string) answer {
		a := answer{headers: [][2]string{{":status", "200"}, {"content-type", "text/html"}, {"x-app", "1"}}, chunks: body}
		for _, h := range req {
			if strings.EqualFold(h[0], "accept-encoding") && strings.Contains(h[1], "gzip") {
				a.headers = append(a.headers, [2]string{"content-encoding", "gzip"})
				z := gzipped(strings.Join(body, ""))
				a.chunks = []string{z[:len(z)/2], z[len(z)/2:]} // real gzip, in two pieces
			}
		}
		return a
	}
}

// brBackend answers in brotli, which the service does not read.
func brBackend(body string) func([][2]string) answer {
	return func([][2]string) answer {
		return answer{headers: [][2]string{{":status", "200"}, {"content-type", "text/html"}, {"content-encoding", "br"}},
			chunks: []string{"\x1b" + body}}
	}
}

func gzipped(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s)) // a bytes.Buffer does not fail
	_ = w.Close()
	return b.String()
}

func jsonBackend(body string) func([][2]string) answer {
	return func([][2]string) answer {
		return answer{headers: [][2]string{{":status", "200"}, {"content-type", "application/json"}}, chunks: []string{body}}
	}
}

func render(headers [][2]string, body string) string {
	var b strings.Builder
	for _, h := range headers {
		fmt.Fprintf(&b, "%s: %s\n", h[0], h[1])
	}
	return b.String() + "\n" + body
}

func mutate(hs [][2]string, m *extprocv3.HeaderMutation) [][2]string {
	if m == nil {
		return hs
	}
	out := slices.DeleteFunc(slices.Clone(hs), func(h [2]string) bool {
		return slices.ContainsFunc(m.GetRemoveHeaders(), func(r string) bool { return strings.EqualFold(r, h[0]) })
	})
	for _, s := range m.GetSetHeaders() {
		out = append(out, [2]string{s.GetHeader().GetKey(), string(s.GetHeader().GetRawValue())})
	}
	return out
}

func toMap(hs [][2]string) *corev3.HeaderMap {
	m := &corev3.HeaderMap{}
	for _, h := range hs {
		m.Headers = append(m.Headers, &corev3.HeaderValue{Key: h[0], RawValue: []byte(h[1])})
	}
	return m
}

func immediate(r *extprocv3.ProcessingResponse) (string, bool) {
	ir := r.GetImmediateResponse()
	if ir == nil {
		return "", false
	}
	return render([][2]string{{":status", fmt.Sprint(int32(ir.GetStatus().GetCode()))}}, string(ir.GetBody())), true
}

// viaEdge runs one exchange through Envoy with the filter (c != nil) or without it (c == nil) and returns what the
// customer receives. With observing, any request to hold the answer is an error.
func viaEdge(t *testing.T, c extprocv3.ExternalProcessorClient, observing bool, req [][2]string, reqBody string, up func([][2]string) answer) string {
	t.Helper()
	if c == nil {
		a := up(req)
		return render(a.headers, strings.Join(a.chunks, ""))
	}
	s := open(t, c)
	defer func() { _ = s.s.CloseSend() }()
	r := s.send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: toMap(req), EndOfStream: reqBody == ""}}})
	if out, ok := immediate(r); ok {
		return out
	}
	req = mutate(req, r.GetRequestHeaders().GetResponse().GetHeaderMutation())
	if reqBody != "" && r.GetModeOverride().GetRequestBodyMode() != filterv3.ProcessingMode_NONE && r.GetModeOverride() != nil {
		r = s.send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: []byte(reqBody), EndOfStream: true}}})
		if out, ok := immediate(r); ok {
			return out
		}
		req = mutate(req, r.GetRequestBody().GetResponse().GetHeaderMutation())
	}
	a := up(req)
	r = s.send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: toMap(a.headers)}}})
	if out, ok := immediate(r); ok {
		return out
	}
	headers := mutate(a.headers, r.GetResponseHeaders().GetResponse().GetHeaderMutation())
	mode := r.GetModeOverride().GetResponseBodyMode()
	if observing && mode != filterv3.ProcessingMode_NONE && mode != filterv3.ProcessingMode_STREAMED {
		t.Errorf("observation asked the edge to hold the answer: %v", mode)
	}
	chunks := a.chunks
	if mode == filterv3.ProcessingMode_BUFFERED || mode == filterv3.ProcessingMode_BUFFERED_PARTIAL {
		chunks = []string{strings.Join(a.chunks, "")}
	}
	var body strings.Builder
	for i, ch := range chunks {
		if mode == filterv3.ProcessingMode_NONE {
			body.WriteString(ch)
			continue
		}
		r = s.send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{Body: []byte(ch), EndOfStream: i == len(chunks)-1}}})
		if out, ok := immediate(r); ok {
			return out
		}
		cr := r.GetResponseBody().GetResponse()
		headers = mutate(headers, cr.GetHeaderMutation())
		if bm := cr.GetBodyMutation(); bm != nil {
			ch = string(bm.GetBody())
		}
		body.WriteString(ch)
	}
	return render(headers, body.String())
}

// observer is a guard in observation that records findings safely across goroutines.
type observer struct {
	g      *Guard
	mu     sync.Mutex
	events []Event
	logs   []string
	wait   chan struct{} // closed by the test: until then each finding blocks (latency test)
}

func newObserver(t *testing.T, claims map[string]any) *observer {
	t.Helper()
	cfg, err := ParseConfig([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	ow, err := ParseOwners([]byte(ownersJSON))
	if err != nil {
		t.Fatal(err)
	}
	o := &observer{}
	o.g = New(cfg, ow, DefaultModes(), Options{Context: fakeCtx{claims}, Key: []byte("test-key"),
		Log: func(s string) { o.mu.Lock(); o.logs = append(o.logs, s); o.mu.Unlock() },
		Event: func(e Event) {
			if o.wait != nil {
				<-o.wait
			}
			o.mu.Lock()
			o.events = append(o.events, e)
			o.mu.Unlock()
		}})
	return o
}

// outcomes waits up to d for n findings and returns them as "relation/outcome".
func (o *observer) outcomes(t *testing.T, n int, d time.Duration) []string {
	t.Helper()
	for end := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		o.mu.Lock()
		var out []string
		for _, e := range o.events {
			out = append(out, e.Relation+"/"+e.Outcome)
		}
		o.mu.Unlock()
		if len(out) >= n || time.Now().After(end) {
			return out
		}
	}
}

func hdr(kv ...string) [][2]string {
	out := [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "app.example.com"}, {"x-request-id", "req-7"}}
	if len(kv) > 1 && kv[0] == ":method" {
		out = out[1:]
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, [2]string{kv[i], kv[i+1]})
	}
	return out
}

func TestObservationAnswerIsByteForByteTheSame(t *testing.T) {
	big := strings.Repeat("x", 400<<10)
	cases := []struct {
		name    string
		req     [][2]string
		reqBody string
		up      func([][2]string) answer
		finding string // expected "relation/outcome", or ""
	}{
		{"covered, client accepts gzip", hdr(":path", "/conta/?id=2", "possessio-context", "valid", "accept-encoding", "gzip, br"),
			"", backend("<td>", canB, "</td>"), "cross_account/would_block"},
		{"covered, gzip and clean", hdr(":path", "/conta/?id=1", "possessio-context", "valid", "accept-encoding", "gzip"),
			"", backend("<td>", canA, "</td>"), ""},
		{"covered, brotli is not read", hdr(":path", "/conta/?id=2", "possessio-context", "valid", "accept-encoding", "br"),
			"", brBackend("<td>" + canB + "</td>"), "-/uninspectable_would_block"},
		{"covered, another customer's canary, streamed in pieces", hdr(":path", "/conta/?id=2", "possessio-context", "valid"),
			"", backend("<html><td>", canB, "</td>", "</html>"), "cross_account/would_block"},
		{"covered, owner field of another account", hdr(":path", "/v1/accounts/7", "possessio-context", "valid"),
			"", jsonBackend(`{"account_id":"2002","items":[{"owner":"1001"}]}`), "owner_field/would_block"},
		{"covered, clean", hdr(":path", "/conta/?id=1", "possessio-context", "valid"), "", backend("<td>", canA, "</td>"), ""},
		{"covered, larger than max_body", hdr(":path", "/strict/x", "possessio-context", "valid"), "",
			backend(big, big, big), "-/uninspectable_would_block"},
		{"covered, account data to nobody", hdr(":path", "/conta/"), "", backend(canA), "credential_necessity/would_block"},
		{"covered, made-up session cookie", hdr(":path", "/conta/", "cookie", "PHPSESSID=forged"), "", backend("ok"), ""},
		{"uncovered", hdr(":path", "/static/app.js", "accept-encoding", "gzip"), "", backend("js"), ""},
		{"login form", hdr(":method", "POST", ":path", "/login.php", "cookie", "PHPSESSID=abc"), "username=ana&password=x",
			func([][2]string) answer {
				return answer{headers: [][2]string{{":status", "302"}, {"location", "index.php"}}}
			}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := newObserver(t, alice)
			c := epClientFor(t, NewExtProc(o.g))
			off := viaEdge(t, nil, true, tc.req, tc.reqBody, tc.up)
			on := viaEdge(t, c, true, tc.req, tc.reqBody, tc.up)
			if on != off {
				t.Fatalf("observation changed the answer:\n--- off\n%.300s\n--- observing\n%.300s", off, on)
			}
			wait := 2 * time.Second
			if tc.finding == "" {
				wait = 200 * time.Millisecond // findings come right after the last piece; none is expected
			}
			got := o.outcomes(t, 1, wait)
			if tc.finding == "" && len(got) != 0 {
				t.Fatalf("unexpected findings %v", got)
			}
			if tc.finding != "" && !slices.Contains(got, tc.finding) {
				t.Fatalf("the finding must be recorded, and only recorded: want %s, got %v", tc.finding, got)
			}
		})
	}
}

// A quarantine started in enforce refuses nothing once the operator demotes (BK-QC15).
func TestObservationAfterDemoteRefusesNothing(t *testing.T) {
	o := newObserver(t, alice)
	o.g.SwapModes(canaryEnforced)
	c := epClientFor(t, NewExtProc(o.g))
	req, up := hdr(":path", "/conta/?id=2", "possessio-context", "valid"), backend("<td>", canB, "</td>")
	if got := viaEdge(t, c, false, req, "", up); !strings.HasPrefix(got, ":status: 403\n") {
		t.Fatalf("enforce blocks: %q", got)
	}
	o.g.SwapModes(DefaultModes())
	for _, r := range [][][2]string{req, hdr(":path", "/other", "possessio-context", "valid")} {
		if on, off := viaEdge(t, c, true, r, "", up), viaEdge(t, nil, true, r, "", up); on != off {
			t.Fatalf("demoted, yet the answer changed:\n%s\n%s", off, on)
		}
	}
}

// The answer is let through before it is read: a slow finding costs the customer nothing (BK-QC18).
func TestObservationLetsThePieceGoBeforeReading(t *testing.T) {
	o := newObserver(t, alice)
	o.wait = make(chan struct{})
	defer close(o.wait)
	s := open(t, epClientFor(t, NewExtProc(o.g)))
	s.send(reqHeaders(true, ":path", "/conta/?id=2", "possessio-context", "valid"))
	s.send(respHeaders(":status", "200", "content-type", "text/html"))
	if err := s.s.Send(respBody("<td>" + canB + "</td>")); err != nil {
		t.Fatal(err)
	}
	got := make(chan *extprocv3.ProcessingResponse, 1)
	go func() { r, _ := s.s.Recv(); got <- r }()
	select {
	case r := <-got:
		if r.GetResponseBody() == nil || r.GetResponseBody().GetResponse() != nil {
			t.Fatalf("the piece goes on untouched: %v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the answer waited for the reading")
	}
}

// BK-QC34, ST-1274: what a finding writes has no value from the answer: no document number, card, token, canary or
// subject; owners appear only as a keyed hash, which a list of every document number cannot reverse.
func TestFindingsCarryNoValueFromTheAnswer(t *testing.T) {
	const (
		cpf    = "123.456.789-09"
		card   = "4111 1111 1111 1111"
		token  = "tok_test_FAKE0000000000000000"
		cpfRaw = "12345678909"
	)
	body := `{"account_id":"` + cpf + `","card":"` + card + `","token":"` + token + `","items":[{"owner":"` + cpfRaw + `"}],"note":"` + canB + `"}`
	for _, m := range []Modes{DefaultModes(), {Canary: ModeEnforce, OwnerField: ModeEnforce}} {
		o := newObserver(t, alice)
		o.g.SwapModes(m)
		x, _ := o.g.Request(req("GET", "/v1/accounts/7", "possessio-context", "valid"))
		o.g.ResponseHeaders(x, 200, [][2]string{{"content-type", "application/json"}})
		o.g.ResponseBody(x, []byte(body))
		ev, err := json.Marshal(o.events)
		if err != nil {
			t.Fatal(err)
		}
		counts, _ := json.Marshal(o.g.Counts())
		all := strings.Join(o.logs, "\n") + "\n" + string(ev) + "\n" + string(counts)
		for _, bad := range []string{cpf, cpfRaw, card, strings.ReplaceAll(card, " ", ""), token, canB, "alice", "bob", "dev-a", "1001"} {
			if strings.Contains(all, bad) {
				t.Fatalf("%v: a value of the answer was written: %q in\n%s", m, bad, all)
			}
		}
		var owners []string
		for _, e := range o.events {
			if e.Relation == string(OwnerField) {
				owners = append(owners, e.Owner)
			}
		}
		plain := sha256.Sum256([]byte(cpf))
		if len(owners) != 1 || owners[0] != o.g.mac(cpf) || owners[0] == hex.EncodeToString(plain[:])[:24] {
			t.Fatalf("%v: the owner must be a keyed hash of the value: %v", m, owners)
		}
		if !strings.Contains(string(ev), `"relation":"cross_account"`) {
			t.Fatalf("%v: the canary finding is recorded by relation: %s", m, ev)
		}
	}
}
