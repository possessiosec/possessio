// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/metadata"
)

func declaring(r Request, methods string) Request {
	r.Methods = methods
	return r
}

// BK-WAF72: an application that declares PUT gets PUT, and only PUT; the application beside it, in the same engine,
// keeps the CRS list. The content is inspected as before.
func TestExtraMethodsPerApplication(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	put := func(body string) Request {
		return withMethod(post("/api/BasketItems/9", "application/json", body), "PUT")
	}
	del := withMethod(get("/api/BasketItems/9"), "DELETE")
	// Interleaved on purpose: one request's list must not reach the next.
	for i := 0; i < 3; i++ {
		if v := in.Inspect(declaring(put(`{"quantity":2}`), "PUT")); v.Block {
			t.Fatalf("declared PUT refused: %+v", v)
		}
		if v := in.Inspect(put(`{"quantity":2}`)); !v.Block {
			t.Fatal("PUT passed on an application that did not declare it")
		}
		if v := in.Inspect(declaring(del, "PUT")); !v.Block {
			t.Fatal("DELETE passed on an application that declared only PUT")
		}
		if v := in.Inspect(declaring(del, "PUT,PATCH,DELETE")); v.Block {
			t.Fatalf("declared DELETE refused: %+v", v)
		}
	}
	for name, r := range map[string]Request{
		"SQLi in a declared PUT": put(`{"quantity":"1 UNION SELECT password FROM users--"}`),
		"TRACE":                  withMethod(get("/"), "TRACE"),
	} {
		if v := in.Inspect(declaring(r, "PUT")); !v.Block {
			t.Errorf("%s passed", name)
		}
	}
	for _, r := range []Request{get("/"), post("/api/x", "application/json", `{"a":1}`)} {
		if v := in.Inspect(declaring(r, "PUT")); v.Block {
			t.Errorf("a default method refused with a declaration: %+v", v)
		}
	}
}

// BK-WAF73: a declaration that is not exactly a list of extra methods declares nothing.
func TestExtraMethodsRefuseAnythingElse(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	for _, bad := range []string{"", "put", "PUT ", " PUT", "PUT PATCH", "PUT,", ",PUT", "PUT,PUT", "PUT,TRACE", "PUT,CONNECT",
		"GET,PUT", "*", "PUT,DELETE'", "%{request_method}", "PUT\nDELETE"} {
		r := declaring(withMethod(post("/api/x", "application/json", `{"a":1}`), "PUT"), bad)
		if v := in.Inspect(r); !v.Block {
			t.Errorf("declaration %q let PUT through", bad)
		}
	}
	r := get("/api/x")
	r.Headers = append(r.Headers, [2]string{MethodsMetadataKey, "DELETE"})
	if v := in.Inspect(withMethod(r, "DELETE")); !v.Block {
		t.Error("a request header declared a method")
	}
}

// BK-WAF72: with -allowed-methods too, an application gets both lists.
func TestExtraMethodsAddToTheServiceList(t *testing.T) {
	c := Default(ModeEnforce)
	c.AllowedMethods = []string{"GET", "POST", "PATCH"}
	in, err := NewInspector(c, &logSink{})
	if err != nil {
		t.Fatal(err)
	}
	for m, want := range map[string]struct{ plain, declared bool }{"PATCH": {true, true}, "DELETE": {false, true}, "PUT": {false, false}} {
		r := withMethod(post("/api/x", "application/json", `{"a":1}`), m)
		if v := in.Inspect(r); v.Block == want.plain {
			t.Errorf("%s without a declaration: %+v", m, v)
		}
		if v := in.Inspect(declaring(r, "DELETE")); v.Block == want.declared {
			t.Errorf("%s with DELETE declared: %+v", m, v)
		}
	}
}

// BK-WAF72, BK-WAF73: the declaration comes from the stream metadata, exactly one value.
func TestExtraMethodsFromTheStream(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	c := client(t, NewExtProc(in))
	refused := func(kv ...string) bool {
		t.Helper()
		st, err := c.Process(metadata.AppendToOutgoingContext(context.Background(), kv...))
		if err != nil {
			t.Fatal(err)
		}
		h := &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
			{Key: ":method", RawValue: []byte("DELETE")}, {Key: ":path", RawValue: []byte("/api/x/9")},
			{Key: ":authority", RawValue: []byte("api.example.com")}, {Key: "x-request-id", RawValue: []byte("req-m")}}}
		_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{Headers: h, EndOfStream: true}}})
		r, err := st.Recv()
		if err != nil {
			t.Fatal(err)
		}
		return r.GetImmediateResponse() != nil
	}
	if refused(MethodsMetadataKey, "DELETE") {
		t.Error("the edge's declaration was ignored")
	}
	if !refused() || !refused(MethodsMetadataKey, "DELETE", MethodsMetadataKey, "DELETE") {
		t.Error("DELETE passed without exactly one declaration")
	}
}

// renderAppsFails runs apps.sh render on a list it should refuse; it says what the script printed, and that nothing was
// written.
func renderAppsFails(t *testing.T, apps string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Fatal("sh ausente: o teste roda o apps.sh")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apps.env"), []byte(apps), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", `sh apps.sh render "$OUT_DIR/apps.env" "$OUT_DIR/gate.json" "$OUT_DIR/envoy.yaml"`)
	cmd.Dir = "../../deploy/container"
	cmd.Env = append(os.Environ(), "OUT_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if _, serr := os.Stat(filepath.Join(dir, "gate.json")); serr == nil {
		t.Error("gate.json written from a list that should be refused")
	}
	return string(out), err
}

// BK-WAF72: apps.sh writes the declaration of each application, on its own virtual host and on its WebSocket route,
// and nothing for an application without it; it refuses anything else before writing.
func TestAppsRenderExtraMethods(t *testing.T) {
	const line = "POSSESSIO_APP_2_EXTRA_METHODS=PUT,DELETE\n"
	_, envoy, _ := renderAppsFiles(t, twoLimits+line+"POSSESSIO_APP_2_WEBSOCKET=on\n")
	const want = `{ key: x-possessio-methods, value: "PUT,DELETE" }`
	if n := strings.Count(vhostBlock(t, envoy, "api"), want); n != 2 {
		t.Errorf("api: %d declarations, want 2 (application and WebSocket route)", n)
	}
	if strings.Contains(vhostBlock(t, envoy, "web"), "x-possessio-methods") {
		t.Error("web: a declaration it did not make")
	}
	for _, bad := range []string{"put", "PUT,", ",PUT", "PUT,PUT", "TRACE", "GET", "PUT,CONNECT", "PUTDELETE"} {
		if out, err := renderAppsFails(t, twoLimits+"POSSESSIO_APP_2_EXTRA_METHODS="+bad+"\n"); err == nil || !strings.Contains(out, "EXTRA_METHODS") {
			t.Errorf("%s: %v %s", bad, err, out)
		}
	}
}
