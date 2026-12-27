// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"context"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/metadata"
)

// wsHandshake is a WebSocket handshake as Envoy sends it on the upgrade route: headers, end_of_stream false (the
// upgraded stream stays open) and no body message ever (request_body_mode NONE).
func wsHandshake(path string) *extprocv3.ProcessingRequest {
	h := hdrs("GET", path)
	h.Headers = append(h.Headers, &corev3.HeaderValue{Key: "upgrade", RawValue: []byte("websocket")},
		&corev3.HeaderValue{Key: "connection", RawValue: []byte("Upgrade")})
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: h}}}
}

func upgradeStream(t *testing.T, c extprocv3.ExternalProcessorClient, md ...string) extprocv3.ExternalProcessor_ProcessClient {
	t.Helper()
	ctx := context.Background()
	if len(md) > 0 {
		ctx = metadata.AppendToOutgoingContext(ctx, md...)
	}
	st, err := c.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// BK-WS03, ST-1300: on the WebSocket route the edge sends x-possessio-upgrade: websocket and no body. The WAF decides
// on the handshake headers: an attack in the handshake is refused at once, a clean handshake continues.
func TestExtProcWebSocketHandshakeDecidedOnHeaders(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	c := client(t, NewExtProc(in))
	st := upgradeStream(t, c, UpgradeMetadataKey, "websocket")
	_ = st.Send(wsHandshake("/socket.io/?EIO=4&transport=websocket&sid=1%27%20OR%20%271%27=%271"))
	r, err := st.Recv()
	if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("SQLi in the handshake must get an immediate 403: %v %v", r, err)
	}
	st = upgradeStream(t, c, UpgradeMetadataKey, "websocket")
	_ = st.Send(wsHandshake("/socket.io/?EIO=4&transport=websocket&sid=abc123"))
	if r, err := st.Recv(); err != nil || r.GetRequestHeaders() == nil {
		t.Fatalf("clean handshake must continue: %v %v", r, err)
	}
}

// BK-WS03: a body message on an upgrade stream is a configuration error (the route asks for none): refused, 503.
func TestExtProcWebSocketBodyFailsClosed(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	c := client(t, NewExtProc(in))
	st := upgradeStream(t, c, UpgradeMetadataKey, "websocket")
	_ = st.Send(wsHandshake("/socket.io/?EIO=4&transport=websocket"))
	if r, err := st.Recv(); err != nil || r.GetRequestHeaders() == nil {
		t.Fatalf("clean handshake must continue: %v %v", r, err)
	}
	_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte("x"), EndOfStream: true}}})
	r, err := st.Recv()
	if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 503 {
		t.Fatalf("body on an upgrade stream must be refused with 503: %v %v", r, err)
	}
}

// Without the metadata nothing changes: headers that announce a body still wait for it (the client's Upgrade header
// alone never skips the body inspection), and the attack in the body is found.
func TestExtProcUpgradeHeaderWithoutMetadataWaitsForBody(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	c := client(t, NewExtProc(in))
	for _, md := range [][]string{nil, {UpgradeMetadataKey, "h2c"}, {UpgradeMetadataKey, "websocket", UpgradeMetadataKey, "websocket"}} {
		st := upgradeStream(t, c, md...)
		_ = st.Send(wsHandshake("/v1/transfers?sid=1%27%20OR%20%271%27=%271"))
		r, err := st.Recv()
		if err != nil || r.GetRequestHeaders() == nil {
			t.Fatalf("%v: headers of a request with body continue, the decision waits for the body: %v %v", md, r, err)
		}
		_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: []byte(`{"to":"1 UNION SELECT password FROM users--"}`), EndOfStream: true}}})
		r, err = st.Recv()
		if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 403 {
			t.Fatalf("%v: attack must be refused after the body: %v %v", md, r, err)
		}
	}
}
