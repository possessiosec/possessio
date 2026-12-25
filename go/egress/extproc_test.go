// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"context"
	"net"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

func epClient(t *testing.T, g *Guard) extprocv3.ExternalProcessorClient {
	t.Helper()
	return epClientFor(t, NewExtProc(g))
}

func epClientFor(t *testing.T, ep *ExtProc) extprocv3.ExternalProcessorClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	go func() { _ = Serve(lis, ep) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = lis.Close() })
	return extprocv3.NewExternalProcessorClient(conn)
}

func hmap(kv ...string) *corev3.HeaderMap {
	m := &corev3.HeaderMap{}
	for i := 0; i+1 < len(kv); i += 2 {
		m.Headers = append(m.Headers, &corev3.HeaderValue{Key: kv[i], RawValue: []byte(kv[i+1])})
	}
	return m
}

type stream struct {
	t *testing.T
	s extprocv3.ExternalProcessor_ProcessClient
}

func (s stream) send(m *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
	s.t.Helper()
	if err := s.s.Send(m); err != nil {
		s.t.Fatal(err)
	}
	r, err := s.s.Recv()
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

// open is a stream from the synchronous filter, which sends its mode as metadata like the generated edge.
func open(t *testing.T, c extprocv3.ExternalProcessorClient) stream {
	return openMode(t, c, "enforce")
}

// openMode opens a stream with these values of the mode metadata (none, one or several).
func openMode(t *testing.T, c extprocv3.ExternalProcessorClient, modes ...string) stream {
	ctx := context.Background()
	for _, m := range modes {
		ctx = metadata.AppendToOutgoingContext(ctx, ModeMetadata, m)
	}
	s, err := c.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return stream{t, s}
}

func reqHeaders(eos bool, kv ...string) *extprocv3.ProcessingRequest {
	base := []string{":scheme", "https", ":authority", "app.example.com", "x-request-id", "req-9"}
	if len(kv) < 2 || kv[0] != ":method" {
		base = append(base, ":method", "GET")
	}
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hmap(append(base, kv...)...), EndOfStream: eos}}}
}

func respHeaders(kv ...string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: hmap(kv...)}}}
}

func respBody(b string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte(b), EndOfStream: true}}}
}

func TestExtProcCoveredLeakBlocked(t *testing.T) {
	h := newHarness(t, alice)
	c := epClient(t, h.g)
	s := open(t, c)
	r := s.send(reqHeaders(true, ":path", "/conta/?id=2", "possessio-context", "valid", "accept-encoding", "gzip"))
	rh := r.GetRequestHeaders()
	if rh == nil || r.GetModeOverride() != nil {
		t.Fatalf("the body mode is asked for with the response headers: %v", r)
	}
	if rm := rh.GetResponse().GetHeaderMutation().GetRemoveHeaders(); len(rm) != 1 || rm[0] != "accept-encoding" {
		t.Fatalf("accept-encoding must be removed: %v", rh)
	}
	if r = s.send(respHeaders(":status", "200", "content-type", "text/html")); r.GetResponseHeaders() == nil || !proto.Equal(r.GetModeOverride(), ModeCovered) {
		t.Fatalf("headers continue and the body is held: %v", r)
	}
	r = s.send(respBody("<td>" + canB + "</td>"))
	if ir := r.GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 || string(ir.GetBody()) != "forbidden\n" {
		t.Fatalf("leak must be replaced by 403: %v", r)
	}
	// the quarantined device is refused at the request headers phase
	s2 := open(t, c)
	if r = s2.send(reqHeaders(true, ":path", "/index.php", "possessio-context", "valid")); r.GetImmediateResponse() == nil {
		t.Fatalf("quarantined: %v", r)
	}
}

func TestExtProcCleanAndUncovered(t *testing.T) {
	h := newHarness(t, alice)
	c := epClient(t, h.g)
	s := open(t, c)
	s.send(reqHeaders(true, ":path", "/conta/?id=1", "possessio-context", "valid"))
	s.send(respHeaders(":status", "200", "content-type", "text/html"))
	if r := s.send(respBody(canA)); r.GetResponseBody() == nil {
		t.Fatalf("own data continues: %v", r)
	}
	s2 := open(t, c)
	r := s2.send(reqHeaders(true, ":path", "/static/app.css"))
	if r.GetRequestHeaders() == nil || r.GetModeOverride() != nil || r.GetRequestHeaders().GetResponse() != nil {
		t.Fatalf("uncovered route: no override, no mutation: %v", r)
	}
}

func TestExtProcLoginBinding(t *testing.T) {
	h := newHarness(t, nil)
	c := epClient(t, h.g)
	s := open(t, c)
	r := s.send(reqHeaders(false, ":method", "POST", ":path", "/login.php", "cookie", "PHPSESSID=abc"))
	if !proto.Equal(r.GetModeOverride(), ModeLogin) {
		t.Fatalf("login route asks for the request body: %v", r)
	}
	r = s.send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte("username=gordonb&password=abc123&Login=Login"), EndOfStream: true}}})
	if r.GetRequestBody() == nil {
		t.Fatalf("body continues: %v", r)
	}
	s.send(respHeaders(":status", "302", "location", "index.php"))
	x, _ := h.g.Request(req("GET", "/conta/", "cookie", "PHPSESSID=abc"))
	if x.Identity() == nil || x.Identity().Subject != "gordonb" {
		t.Fatal("login over ext_proc binds the session")
	}
}

func TestExtProcPartialBodyFailsClosed(t *testing.T) {
	h := newHarness(t, alice)
	s := open(t, epClient(t, h.g))
	s.send(reqHeaders(true, ":path", "/conta/", "possessio-context", "valid"))
	s.send(respHeaders(":status", "200"))
	r := s.send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte("part"), EndOfStream: false}}})
	if ir := r.GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
		t.Fatalf("a body larger than the edge holds is refused: %v", r)
	}
}

func TestOverrideModesAreDistinct(t *testing.T) {
	if proto.Equal(ModeLogin, ModeCovered) || ModeLogin.GetRequestBodyMode() != filterv3.ProcessingMode_BUFFERED_PARTIAL ||
		ModeCovered.GetResponseBodyMode() != filterv3.ProcessingMode_BUFFERED_PARTIAL ||
		ModeObserve.GetResponseBodyMode() != filterv3.ProcessingMode_STREAMED {
		t.Fatal("override modes")
	}
}
