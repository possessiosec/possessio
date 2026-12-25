// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"possessiosec.com/possessio/go/internal/handover"
)

// ExtProc is the Envoy ext_proc server of possessio-csp (BK-CP70). Envoy sends request and response headers; the
// server asks for a body only where it needs one (mode override): the report endpoint (request body, buffered),
// HTML pages of learning routes and scripts of monitored routes (response body, streamed and passed on unchanged),
// and scripts of enforced routes (response body, buffered, so a changed script never reaches the browser).
type ExtProc struct {
	extprocv3.UnimplementedExternalProcessorServer
	policy  atomic.Pointer[Policy]
	sink    *Sink
	limiter *Limiter
	dedup   *Dedup
	now     func() time.Time

	// LearnBytes is the ceiling of held; past it the page goes through and is not read.
	LearnBytes int64
	held       atomic.Int64

	mu      sync.Mutex
	seen    map[string]bool            // events already written, bounded
	clients map[string]map[string]bool // item -> distinct client addresses that received it, bounded
	refused map[string]int             // reason -> reports dropped since the last flush, past the first
}

const maxSeen = 20000

// DefaultLearnBytes bounds the pages and scripts held at the same time only to learn from them (BK-CP47).
const DefaultLearnBytes = 16 << 20

// NewExtProc serves the policy p and writes events to sink.
func NewExtProc(p *Policy, sink *Sink) *ExtProc {
	s := &ExtProc{sink: sink, LearnBytes: DefaultLearnBytes, limiter: NewLimiter(20, 0.5, 400, 50, nil), dedup: NewDedup(5000), now: time.Now,
		seen: map[string]bool{}, clients: map[string]map[string]bool{}, refused: map[string]int{}}
	s.policy.Store(p)
	return s
}

// Swap installs a new policy version; streams in flight finish with the version they started with.
func (s *ExtProc) Swap(p *Policy) { s.policy.Store(p) }

// Policy is the version in force.
func (s *ExtProc) Policy() *Policy { return s.policy.Load() }

// dropped records a refused report: the first of each reason in the minute at once, the others as one count at the
// next flush, so a flood of reports cannot push what was learned out of the rotated log (BK-CP24).
func (s *ExtProc) dropped(reason string) {
	s.mu.Lock()
	n, seen := s.refused[reason]
	if seen {
		s.refused[reason] = n + 1
	} else {
		s.refused[reason] = 0
	}
	s.mu.Unlock()
	if !seen {
		s.sink.Write(Event{Event: "csp.report.dropped", Reason: reason})
	}
}

// FlushRepeats writes the repeat counts of dropped and deduplicated reports (called every minute by the server).
func (s *ExtProc) FlushRepeats() {
	s.mu.Lock()
	refused := s.refused
	s.refused = map[string]int{}
	s.mu.Unlock()
	for reason, n := range refused {
		if n > 0 {
			s.sink.Write(Event{Event: "csp.report.dropped", Count: n, Reason: reason})
		}
	}
	rep, over := s.dedup.Flush()
	for k, n := range rep {
		f := strings.Split(k, "\x00")
		if len(f) != 7 {
			continue
		}
		s.sink.Write(Event{Event: "csp.violation.repeat", App: f[0], Route: f[1], Count: n,
			Violation: &Violation{Document: f[2], Directive: f[3], Blocked: f[4], Source: f[5], Disposition: f[6]}})
	}
	if over > 0 {
		s.sink.Write(Event{Event: "csp.report.dropped", Count: over, Reason: "dedup table full"})
	}
}

// firstSeen reports whether the key is new for this process. The table is bounded: when full it is cleared, and
// items are written again (more lines, never fewer).
func (s *ExtProc) firstSeen(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[k] {
		return false
	}
	if len(s.seen) >= maxSeen {
		s.seen = map[string]bool{}
	}
	s.seen[k] = true
	return true
}

// learned reports, once, that an item has now been received by n distinct client addresses (BK-CP46): one client
// alone (an attacker probing the page) cannot put anything in the inventory.
func (s *ExtProc) learned(k, addr string, n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := s.clients[k]
	if set == nil {
		if len(s.clients) >= maxSeen {
			s.clients = map[string]map[string]bool{}
		}
		set = map[string]bool{}
		s.clients[k] = set
	}
	if len(set) >= n || set[addr] {
		return false
	}
	set[addr] = true
	return len(set) == n
}

type phase int

const (
	phaseNone phase = iota
	phaseReport
	phaseHTML
	phaseScript
)

type stream struct {
	p        *Policy
	app      *App
	route    *Route
	host     string
	path     string // no query
	target   string // decoded request target, for the reflection filter
	addr     string
	ctype    string
	phase    phase
	buffered bool // enforce: one buffered body
	encoding string
	body     []byte
	over     bool
	read     bool // whole page held, inventory due after the answer
	skip     bool // over the memory ceiling: passed on, not read
}

// drop releases what the stream holds.
func (s *ExtProc) drop(st *stream) {
	if !st.buffered {
		s.held.Add(-int64(len(st.body)))
	}
	st.body = nil
}

func headerMap(m *corev3.HeaderMap) map[string]string {
	out := map[string]string{}
	for _, h := range m.GetHeaders() {
		v := h.GetValue()
		if len(h.GetRawValue()) > 0 {
			v = string(h.GetRawValue())
		}
		k := strings.ToLower(h.GetKey())
		prev, seen := out[k]
		switch {
		case !seen:
			out[k] = v
		case !strings.HasPrefix(k, ":") && k != "host":
			out[k] = prev + ", " + v // repeated field: one list; pseudo-headers keep the first
		}
	}
	return out
}

func clientAddr(h map[string]string) string {
	if a := strings.TrimSpace(h["x-envoy-external-address"]); a != "" {
		return a
	}
	if x := h["x-forwarded-for"]; x != "" {
		parts := strings.Split(x, ",")
		return strings.TrimSpace(parts[len(parts)-1])
	}
	return "unknown"
}

func hostOf(h map[string]string) string {
	a := h[":authority"]
	if a == "" {
		a = h["host"]
	}
	return strings.ToLower(a)
}

func mode(resp extprocfilterv3.ProcessingMode_HeaderSendMode, body extprocfilterv3.ProcessingMode_BodySendMode) *extprocfilterv3.ProcessingMode {
	return &extprocfilterv3.ProcessingMode{ResponseHeaderMode: resp, ResponseBodyMode: body}
}

func immediate(code typev3.StatusCode, body string) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: code},
			Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{
				{Header: &corev3.HeaderValue{Key: "cache-control", RawValue: []byte("no-store")}},
				{Header: &corev3.HeaderValue{Key: "content-type", RawValue: []byte("text/plain; charset=utf-8")}},
			}},
			Body:    []byte(body),
			Details: "possessio_csp",
		}}}
}

func (s *ExtProc) Process(gs extprocv3.ExternalProcessor_ProcessServer) error {
	st := &stream{p: s.policy.Load()}
	defer s.drop(st)
	for {
		msg, err := gs.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var resp *extprocv3.ProcessingResponse
		switch r := msg.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			resp = s.requestHeaders(st, r.RequestHeaders)
		case *extprocv3.ProcessingRequest_RequestBody:
			resp = s.requestBody(st, r.RequestBody)
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			resp = s.responseHeaders(st, r.ResponseHeaders)
		case *extprocv3.ProcessingRequest_ResponseBody:
			resp = s.responseBody(st, r.ResponseBody)
		case *extprocv3.ProcessingRequest_RequestTrailers:
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestTrailers{RequestTrailers: &extprocv3.TrailersResponse{}}}
		case *extprocv3.ProcessingRequest_ResponseTrailers:
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extprocv3.TrailersResponse{}}}
		default:
			continue
		}
		if err := gs.Send(resp); err != nil {
			return err
		}
		if st.read { // the browser already has the page: reading it adds no latency
			st.read = false
			s.inventory(st)
		}
	}
}

func (s *ExtProc) requestHeaders(st *stream, rh *extprocv3.HttpHeaders) *extprocv3.ProcessingResponse {
	h := headerMap(rh.GetHeaders())
	st.host = hostOf(h)
	st.path = strings.SplitN(strings.SplitN(h[":path"], "?", 2)[0], "#", 2)[0]
	st.addr = clientAddr(h)
	st.target = DecodeTarget(h[":path"])
	st.app, st.route = st.p.Lookup(st.host, st.path)
	ok := &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{}}}

	// The report endpoint answers here and never reaches the legacy application (BK-CP20), on every host the
	// edge serves, so a page of any protected application can report.
	if st.path == st.p.ReportPath {
		if h[":method"] != "POST" {
			return immediate(405, "method not allowed\n")
		}
		if rh.GetEndOfStream() {
			return immediate(400, "empty report\n")
		}
		if n, err := strconv.Atoi(h["content-length"]); err == nil && n > MaxReportBytes {
			s.dropped("too large")
			return immediate(413, "report too large\n")
		}
		if !s.limiter.Allow(st.addr) {
			s.dropped("rate")
			return immediate(429, "too many reports\n")
		}
		st.phase = phaseReport
		st.ctype = h["content-type"]
		ok.ModeOverride = &extprocfilterv3.ProcessingMode{RequestBodyMode: extprocfilterv3.ProcessingMode_BUFFERED,
			ResponseHeaderMode: extprocfilterv3.ProcessingMode_SKIP}
		return ok
	}
	if st.route == nil {
		ok.ModeOverride = mode(extprocfilterv3.ProcessingMode_SKIP, extprocfilterv3.ProcessingMode_NONE)
		return ok
	}
	// Ask the backend only for codings the edge can hash (BK-CP34), and only on requests whose answer it reads.
	if readsAnswer(st.route, st.p, h, st.path) {
		if ae, present := h["accept-encoding"]; present {
			if want := StripEncodings(ae); want != ae {
				ok.GetRequestHeaders().Response = &extprocv3.CommonResponse{HeaderMutation: &extprocv3.HeaderMutation{
					SetHeaders: []*corev3.HeaderValueOption{{Header: &corev3.HeaderValue{Key: "accept-encoding", RawValue: []byte(want)},
						AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD}}}}
			}
		}
	}
	if h[":method"] == "HEAD" {
		ok.ModeOverride = mode(extprocfilterv3.ProcessingMode_SEND, extprocfilterv3.ProcessingMode_NONE)
	}
	return ok
}

// readsAnswer reports whether the edge may read the answer to this request, and so needs a coding it can decode
// (BK-CP34). Where a script that cannot be verified is refused (scripts in enforce, or in monitor with the central's
// list), every request counts: an answer in brotli must not slip by unchecked. Elsewhere only what is read: pages on
// learning routes and scripts, told by Sec-Fetch-Dest or, without it, by the extension of the path. Images, styles,
// fonts and API calls keep the browser's Accept-Encoding (brotli, zstd).
func readsAnswer(r *Route, p *Policy, h map[string]string, path string) bool {
	if r.Scripts.Mode == ScriptEnforce || r.Scripts.Mode == ScriptMonitor && len(p.DeniedScripts) > 0 {
		return true
	}
	if r.Scripts.Mode == ScriptOff && !r.Learn {
		return false
	}
	page, script := false, false
	if dest, ok := h["sec-fetch-dest"]; ok {
		switch strings.ToLower(dest) {
		case "document", "iframe", "frame":
			page = true
		case "script", "worker", "sharedworker", "serviceworker":
			script = true
		}
	} else {
		ext := ""
		if i := strings.LastIndexByte(path, '.'); i > strings.LastIndexByte(path, '/') {
			ext = strings.ToLower(path[i:])
		}
		switch ext {
		case ".js", ".mjs", ".cjs":
			script = true
		case "", ".html", ".htm", ".xhtml", ".php", ".asp", ".aspx", ".jsp", ".do", ".action", ".cgi", ".pl":
			page = true
		}
	}
	return script || page && r.Learn
}

func (s *ExtProc) requestBody(st *stream, b *extprocv3.HttpBody) *extprocv3.ProcessingResponse {
	if st.phase != phaseReport || !b.GetEndOfStream() {
		return immediate(400, "bad report\n")
	}
	vs, err := ParseReports(st.ctype, b.GetBody())
	if err != nil {
		s.dropped("malformed")
		return immediate(400, "bad report\n")
	}
	for i := range vs {
		v := vs[i]
		app, route := "", ""
		if a, r := st.p.Lookup(st.host, v.Document); a != nil {
			app = a.ID
			if r != nil {
				route = r.Prefix
			}
		}
		if app == "" {
			continue // a report about a page the edge does not protect: not recorded
		}
		if s.dedup.First(Key(app, route, v)) {
			s.sink.Write(Event{Event: "csp.violation", App: app, Route: route, Version: st.p.Version, Violation: &v})
		}
	}
	return immediate(204, "")
}

func (s *ExtProc) responseHeaders(st *stream, rh *extprocv3.HttpHeaders) *extprocv3.ProcessingResponse {
	h := headerMap(rh.GetHeaders())
	out := &extprocv3.HeadersResponse{}
	resp := &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: out}}
	if st.route == nil {
		return resp
	}
	ct := h["content-type"]
	code, _ := strconv.Atoi(h[":status"])
	st.encoding = h["content-encoding"]
	switch {
	case IsDocument(ct):
		var set []*corev3.HeaderValueOption
		for _, x := range st.p.Headers(st.route) {
			set = append(set, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: x.Name, RawValue: []byte(x.Value)},
				AppendAction: corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD})
		}
		if len(set) > 0 {
			out.Response = &extprocv3.CommonResponse{HeaderMutation: &extprocv3.HeaderMutation{SetHeaders: set}}
		}
		if st.route.Learn && code == 200 && s.learned("r\x00"+st.app.ID+"\x00"+st.route.Prefix, st.addr, st.p.Auto.MinClients) {
			// Enough distinct clients loaded pages of the route for automatic promotion (BK-CP81).
			s.sink.Write(Event{Event: "csp.route.clients", App: st.app.ID, Route: st.route.Prefix, Count: st.p.Auto.MinClients})
		}
		if st.route.Learn && code == 200 && !rh.GetEndOfStream() {
			st.phase = phaseHTML
			resp.ModeOverride = mode(extprocfilterv3.ProcessingMode_SEND, extprocfilterv3.ProcessingMode_STREAMED)
		}
	case IsScript(ct) && code == 200 && (st.route.Scripts.Mode != ScriptOff || st.route.Learn):
		if rh.GetEndOfStream() {
			return s.scriptDone(st, resp, "")
		}
		st.phase = phaseScript
		// Enforce buffers every script; monitor buffers too while the central's list is not empty, so a denied
		// script is refused before it reaches the browser (BK-CP92).
		if st.route.Scripts.Mode == ScriptEnforce || (st.route.Scripts.Mode == ScriptMonitor && len(st.p.DeniedScripts) > 0) {
			if n, err := strconv.Atoi(h["content-length"]); err == nil && n > st.p.MaxScriptBytes && st.encoding == "" {
				return s.scriptDone(st, resp, "")
			}
			st.buffered = true
			resp.ModeOverride = mode(extprocfilterv3.ProcessingMode_SEND, extprocfilterv3.ProcessingMode_BUFFERED)
		} else {
			resp.ModeOverride = mode(extprocfilterv3.ProcessingMode_SEND, extprocfilterv3.ProcessingMode_STREAMED)
		}
	}
	return resp
}

func (s *ExtProc) responseBody(st *stream, b *extprocv3.HttpBody) *extprocv3.ProcessingResponse {
	pass := &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{}}}
	if st.phase != phaseHTML && st.phase != phaseScript {
		return pass
	}
	if st.buffered && !b.GetEndOfStream() {
		// BUFFERED sends one message; anything else is a configuration error and the script is not verified.
		return s.scriptDone(st, pass, "")
	}
	if !st.over && !st.skip {
		if len(st.body)+len(b.GetBody()) > st.p.MaxScriptBytes {
			st.over = true
			s.drop(st)
		} else if !st.buffered && s.held.Add(int64(len(b.GetBody()))) > s.LearnBytes {
			s.held.Add(-int64(len(b.GetBody())))
			st.skip = true
			s.drop(st)
		} else {
			st.body = append(st.body, b.GetBody()...)
		}
	}
	if !b.GetEndOfStream() || st.skip {
		return pass
	}
	if st.phase == phaseHTML {
		st.read = true
		return pass
	}
	digest := ""
	if !st.over {
		if dec, err := Decode(st.encoding, st.body, st.p.MaxScriptBytes); err == nil {
			digest = Digest(dec)
		}
	}
	return s.scriptDone(st, pass, digest)
}

func (s *ExtProc) inventory(st *stream) {
	if st.over {
		s.sink.Write(Event{Event: "csp.inventory", App: st.app.ID, Route: st.route.Prefix, Path: RedactPath(st.path),
			Items: []Item{{KindTruncated, "maxBytes"}}})
		return
	}
	doc, err := Decode(st.encoding, st.body, st.p.MaxScriptBytes)
	if err != nil {
		s.sink.Write(Event{Event: "csp.inventory.skipped", App: st.app.ID, Route: st.route.Prefix, Path: RedactPath(st.path),
			Reason: "encoding " + st.encoding})
		return
	}
	var fresh []Item
	for _, it := range InventoryOf(doc, st.host, st.p.MaxScriptBytes, st.target) {
		if s.learned("i\x00"+st.app.ID+"\x00"+st.route.Prefix+"\x00"+it.Kind+"\x00"+it.Value, st.addr, st.p.LearnClients) {
			fresh = append(fresh, it)
		}
	}
	if len(fresh) > 0 {
		s.sink.Write(Event{Event: "csp.inventory", App: st.app.ID, Route: st.route.Prefix, Path: RedactPath(st.path), Items: fresh})
	}
}

// scriptDone applies CheckScript, writes the event and answers: the response unchanged, or a refusal in enforce.
func (s *ExtProc) scriptDone(st *stream, pass *extprocv3.ProcessingResponse, digest string) *extprocv3.ProcessingResponse {
	v := CheckScript(st.route, st.path, digest)
	if st.route.Scripts.Mode != ScriptOff && st.p.Denied(digest) {
		v = ScriptVerdict{Event: "script.denied", Refuse: true}
	}
	// One line per distinct finding: a script requested a thousand times is not a thousand lines.
	if v.Event != "" && s.firstSeen("e\x00"+v.Event+"\x00"+st.app.ID+"\x00"+st.path+"\x00"+digest+"\x00"+strconv.Itoa(st.p.Version)) {
		s.sink.Write(Event{Event: v.Event, App: st.app.ID, Route: st.route.Prefix, Version: st.p.Version, Path: st.path,
			Digest: digest, Refused: v.Refuse})
	}
	if digest != "" && st.route.Learn && s.learned("s\x00"+st.app.ID+"\x00"+st.path+"\x00"+digest, st.addr, st.p.LearnClients) {
		s.sink.Write(Event{Event: "script.seen", App: st.app.ID, Route: st.route.Prefix, Path: st.path, Digest: digest})
	}
	if v.Refuse {
		if v.Event == "script.denied" {
			return immediate(403, "script refused by the edge: it is on the list of compromised scripts\n")
		}
		return immediate(403, "script refused by the edge: it is not the approved version\n")
	}
	return pass
}

// Serve runs the gRPC server until the listener closes or d leaves (BK-OP61) (loopback only, see the command).
func Serve(d *handover.Drainer, lis net.Listener, s *ExtProc) error {
	g := grpc.NewServer(grpc.MaxRecvMsgSize(4 << 20))
	extprocv3.RegisterExternalProcessorServer(g, s)
	return d.Serve(g, lis)
}

// ServeTLS serves ext_proc over mTLS (BK-H50): cfg must require a verified client certificate and callers lists the
// SPIFFE IDs accepted, checked on every stream.
func ServeTLS(d *handover.Drainer, lis net.Listener, s *ExtProc, cfg *tls.Config, callers map[string]bool) error {
	if cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert || len(callers) == 0 {
		return errors.New("possessio-csp: mTLS needs a verified client certificate and at least one SPIFFE ID")
	}
	g := grpc.NewServer(grpc.MaxRecvMsgSize(4<<20), grpc.Creds(credentials.NewTLS(cfg)),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			if !callerAllowed(ss.Context(), callers) {
				return status.Error(codes.PermissionDenied, "caller not allowed")
			}
			return h(srv, ss)
		}))
	extprocv3.RegisterExternalProcessorServer(g, s)
	return d.Serve(g, lis)
}

func callerAllowed(ctx context.Context, callers map[string]bool) bool {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return false
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return false
	}
	for _, u := range info.State.VerifiedChains[0][0].URIs {
		if callers[u.String()] {
			return true
		}
	}
	return false
}
