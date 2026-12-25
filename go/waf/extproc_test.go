// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"context"
	"net"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func client(t *testing.T, s *ExtProc) extprocv3.ExternalProcessorClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	go func() { _ = Serve(nil, lis, s) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
		if err := lis.Close(); err != nil {
			t.Error(err)
		}
	})
	return extprocv3.NewExternalProcessorClient(conn)
}

func hdrs(method, path string) *corev3.HeaderMap {
	return &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte(method)}, {Key: ":path", RawValue: []byte(path)},
		{Key: ":authority", RawValue: []byte("api.example.com")}, {Key: "x-request-id", RawValue: []byte("req-grpc")},
		{Key: "content-type", RawValue: []byte("application/json")},
	}}
}

func TestExtProcHeadersOnly(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	c := client(t, NewExtProc(in))
	st, err := c.Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs("GET", "/v1/accounts/1"), EndOfStream: true}}})
	r, err := st.Recv()
	if err != nil || r.GetRequestHeaders() == nil {
		t.Fatalf("clean GET must continue: %v %v", r, err)
	}
	st2, _ := c.Process(context.Background())
	_ = st2.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs("GET", "/v1/accounts?id=1%27%20OR%20%271%27=%271"), EndOfStream: true}}})
	r, err = st2.Recv()
	if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("SQLi must get an immediate 403: %v %v", r, err)
	}
}

func TestExtProcBufferedBody(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	c := client(t, NewExtProc(in))
	st, _ := c.Process(context.Background())
	_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs("POST", "/v1/transfers")}}})
	if r, err := st.Recv(); err != nil || r.GetRequestHeaders() == nil {
		t.Fatalf("headers of a request with body continue: %v %v", r, err)
	}
	_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte(`{"to":"1 UNION SELECT password FROM users--"}`), EndOfStream: true}}})
	r, err := st.Recv()
	if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("SQLi in the body must be refused: %v %v", r, err)
	}
}

func TestExtProcStreamedBodyFailsClosed(t *testing.T) {
	in, _ := newInspector(t, ModeMonitor)
	c := client(t, NewExtProc(in))
	st, _ := c.Process(context.Background())
	_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs("POST", "/v1/transfers")}}})
	_, _ = st.Recv()
	_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte(`{"a":`), EndOfStream: false}}})
	r, err := st.Recv()
	if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 503 {
		t.Fatalf("a body chunk that is not the whole body is refused: %v %v", r, err)
	}
}

func TestExtProcSwapPromotes(t *testing.T) {
	mon, _ := newInspector(t, ModeMonitor)
	enf, _ := newInspector(t, ModeEnforce)
	s := NewExtProc(mon)
	c := client(t, s)
	send := func() *extprocv3.ProcessingResponse {
		st, _ := c.Process(context.Background())
		_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs("GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E"), EndOfStream: true}}})
		r, _ := st.Recv()
		return r
	}
	if send().GetImmediateResponse() != nil {
		t.Fatal("monitor must not block")
	}
	s.Swap(enf)
	if send().GetImmediateResponse().GetStatus().GetCode() != 403 || s.Mode() != ModeEnforce {
		t.Fatal("after the swap the WAF enforces")
	}
}
