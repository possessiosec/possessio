// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"bytes"
	"context"
	"encoding/binary"
	"strconv"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/metadata"

	"possessiosec.com/possessio/go/bodylimit"
	prng "possessiosec.com/possessio/go/internal/seeded"
)

const appLimit = 256 << 10

// upload is a multipart body of exactly n bytes with a binary file, as a form's file upload.
func upload(n int) []byte {
	head := "--b0und4ry\r\nContent-Disposition: form-data; name=\"uploaded\"; filename=\"foto.png\"\r\nContent-Type: image/png\r\n\r\n"
	tail := "\r\n--b0und4ry\r\nContent-Disposition: form-data; name=\"Upload\"\r\n\r\nEnviar\r\n--b0und4ry--\r\n"
	r := prng.New(7)
	var b bytes.Buffer
	b.WriteString(head)
	var w [8]byte
	for b.Len() < n-len(tail) {
		binary.LittleEndian.PutUint64(w[:], r.Uint64())
		b.Write(w[:min(8, n-len(tail)-b.Len())])
	}
	b.WriteString(tail)
	return b.Bytes()
}

func uploadRequest(n int, declared string) Request {
	r := post("/up", "multipart/form-data; boundary=b0und4ry", string(upload(n)))
	r.Headers = append(r.Headers, [2]string{"content-length", strconv.Itoa(n)})
	r.BodyLimit = declared
	return r
}

// appInspector holds bodies up to the hard ceiling, as cmd/possessio-waf starts it, with BodyLimit at the default.
func appInspector(t *testing.T, m Mode) *Inspector {
	t.Helper()
	c := Default(m)
	c.BodyLimitMax = bodylimit.Max
	in, err := NewInspector(c, &logSink{})
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// BK-UL05, ST-1121: the WAF takes each request's limit from the edge (stream metadata of the application's virtual
// host). At the declared limit the binary upload passes; at limit+1 it is 413 with rule 18003 in enforce and a
// would-block in monitor. Without a declaration, or with a malformed one or one above what the engines hold, the limit
// is the default (fails closed: a declaration never raises it past the ceiling).
func TestWAFBodyLimitPerApplication(t *testing.T) {
	in := appInspector(t, ModeEnforce)
	for _, c := range []struct {
		n        int
		declared string
		block    bool
	}{
		{appLimit, "262144", false},
		{appLimit + 1, "262144", true},
		{bodylimit.Default, "", false},
		{bodylimit.Default + 1, "", true},
		{bodylimit.Max, "1048576", false},
		{bodylimit.Max + 1, "1048576", true},
		{bodylimit.Min, "1024", false},
		{bodylimit.Min + 1, "1024", true},
		{bodylimit.Default + 1, "1023", true},
		{bodylimit.Default + 1, "1048577", true},
		{8 << 10, "8192", false},
		{8<<10 + 1, "8192", true},
		{bodylimit.Default + 1, "abc", true},
		{bodylimit.Default + 1, "0262144", true},
		{bodylimit.Default + 1, "2097152", true},
		{bodylimit.Default + 1, "262144 ", true},
		{bodylimit.Default + 1, "-1", true},
	} {
		v := in.Inspect(uploadRequest(c.n, c.declared))
		if c.block && (!v.Block || v.Status != 413 || v.Rule != RuleBodyLimit) {
			t.Errorf("%d bytes, limit %q: %+v; want 413 rule %d", c.n, c.declared, v, RuleBodyLimit)
		}
		if !c.block && v.Block {
			t.Errorf("%d bytes, limit %q: %+v; want pass", c.n, c.declared, v)
		}
	}
	mon := appInspector(t, ModeMonitor)
	if v := mon.Inspect(uploadRequest(appLimit+1, "262144")); v.Block || !v.WouldBlock || v.Status != 413 || v.Rule != RuleBodyLimit {
		t.Errorf("monitor, limit+1: %+v", v)
	}
}

// BK-UL05: BodyLimitMax holds the engines at the ceiling and is checked: below BodyLimit or above 16 MiB is refused.
func TestWAFBodyLimitMaxValidated(t *testing.T) {
	c := Default(ModeEnforce)
	c.BodyLimitMax = bodylimit.Max
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []int{c.BodyLimit - 1, 16<<20 + 1} {
		c.BodyLimitMax = bad
		if c.Validate() == nil {
			t.Errorf("BodyLimitMax %d accepted", bad)
		}
	}
}

// The ext_proc stream carries the limit as gRPC metadata the client cannot set (BK-UL05): the same body is 413 on a
// stream without it and passes on the stream of the application with 256 KiB.
func TestExtProcTakesTheBodyLimitFromStreamMetadata(t *testing.T) {
	c := client(t, NewExtProc(appInspector(t, ModeEnforce)))
	send := func(ctx context.Context, n int) *extprocv3.ProcessingResponse {
		st, err := c.Process(ctx)
		if err != nil {
			t.Fatal(err)
		}
		h := &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
			{Key: ":method", RawValue: []byte("POST")}, {Key: ":path", RawValue: []byte("/up")},
			{Key: ":authority", RawValue: []byte("api.example.com")}, {Key: "x-request-id", RawValue: []byte("req-ul")},
			{Key: "content-type", RawValue: []byte("multipart/form-data; boundary=b0und4ry")},
			{Key: "content-length", RawValue: []byte(strconv.Itoa(n))},
		}}
		_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: h}}})
		if r, err := st.Recv(); err != nil || r.GetRequestHeaders() == nil {
			t.Fatalf("headers: %v %v", r, err)
		}
		_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: upload(n), EndOfStream: true}}})
		r, err := st.Recv()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	app := metadata.AppendToOutgoingContext(context.Background(), bodylimit.MetadataKey, "262144")
	if r := send(app, appLimit); r.GetImmediateResponse() != nil {
		t.Errorf("256 KiB on the 256 KiB stream: %v", r)
	}
	if r := send(app, appLimit+1); r.GetImmediateResponse().GetStatus().GetCode() != 413 {
		t.Errorf("256 KiB+1 on the 256 KiB stream: %v", r)
	}
	if r := send(context.Background(), bodylimit.Default+1); r.GetImmediateResponse().GetStatus().GetCode() != 413 {
		t.Errorf("64 KiB+1 on a stream without the limit: %v", r)
	}
	two := metadata.AppendToOutgoingContext(context.Background(), bodylimit.MetadataKey, "262144", bodylimit.MetadataKey, "1048576")
	if r := send(two, bodylimit.Default+1); r.GetImmediateResponse().GetStatus().GetCode() != 413 {
		t.Errorf("two values of the limit: %v", r)
	}
}

// Uma declaração da borda acima do que os motores seguram nunca sobe o limite: vale BodyLimit (falha fechada).
func TestRequestLimitAboveEngineFallsBack(t *testing.T) {
	c := Default(ModeEnforce)
	c.BodyLimitMax = 128 << 10
	if got := c.requestLimit("131072"); got != 128<<10 {
		t.Fatalf("declarado no teto dos motores: %d", got)
	}
	if got := c.requestLimit("262144"); got != c.BodyLimit {
		t.Fatalf("declarado acima dos motores: %d, quer %d", got, c.BodyLimit)
	}
}
