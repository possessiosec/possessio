// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rollout

import (
	"context"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// BK-OP57, ST-1183: the probe of a protected application goes to the local edge with
// the application's own name in TLS and Host, trusts only the edge's
// certificate, and takes the gate's own 401 or 403 (its JSON body) as a living
// path; any other 401/403, an error of the server, a 404, a refused connection
// or a timeout still counts as down.
func TestProbeLocalEdge(t *testing.T) {
	code, host, sni, body := 0, "", "", ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, sni = r.Host, r.TLS.ServerName
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "edge.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := NewProber(nil, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// httptest's certificate names example.com; nothing here resolves it.
	tg := Target{Name: "app-1", Role: RoleApp, Side: SideStable, URL: "https://example.com:8443/", Connect: srv.Listener.Addr().String(), CA: ca, AcceptRefusal: true}
	if err := tg.Validate(); err != nil {
		t.Fatal(err)
	}
	gate401 := `{"error":"invalid_token"}`
	for _, c := range []struct {
		code int
		body string
		want bool
	}{
		{200, "", true}, {302, "", true},
		// the gate's own refusal: edge and gate answered
		{401, gate401, true}, {403, `{"error":"forbidden"}`, true},
		{401, `{"type":"about:blank","title":"Unauthorized","status":401,"error":"invalid_dpop_proof"}`, true},
		// any other 401/403 proves nothing about the gate
		{401, "", false}, {403, "", false}, {403, "request refused\n", false}, {403, "RBAC: access denied", false},
		{401, "<html>login</html>", false}, {401, `{"error":""}`, false}, {401, `{"error":"Invalid Token"}`, false},
		{401, `{"message":"unauthorized"}`, false}, {401, `["invalid_token"]`, false},
		// a gate body on another status is not a refusal
		{404, "", false}, {500, gate401, false}, {503, `{"error":"temporarily_unavailable"}`, false}, {429, gate401, false},
	} {
		code, body = c.code, c.body
		if s := p.Probe(context.Background(), tg); s.OK != c.want {
			t.Fatalf("status %d body %q: OK=%v, want %v", c.code, c.body, s.OK, c.want)
		}
	}
	body = gate401
	if host != "example.com:8443" || sni != "example.com" {
		t.Fatalf("host %q sni %q", host, sni)
	}
	strict := tg
	strict.AcceptRefusal = false
	code = 401
	if p.Probe(context.Background(), strict).OK {
		t.Fatal("401 accepted without accept_refusal")
	}
	code, body = 200, ""
	noCA := tg
	noCA.CA = ""
	if p.Probe(context.Background(), noCA).OK {
		t.Fatal("unknown certificate accepted")
	}
	gone := tg
	gone.CA = ca + ".missing"
	if p.Probe(context.Background(), gone).OK {
		t.Fatal("missing CA file accepted")
	}
	// down for real: nothing listens, or it never answers in time
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := tg
	refused.Connect = ln.Addr().String()
	_ = ln.Close()
	if p.Probe(context.Background(), refused).OK {
		t.Fatal("connection refused counted as up")
	}
	hang, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hang.Close() }()
	slow := tg
	slow.Connect = hang.Addr().String()
	quick, err := NewProber(nil, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if quick.Probe(context.Background(), slow).OK {
		t.Fatal("timeout counted as up")
	}
	for _, bad := range []Target{{Connect: "127.0.0.1"}, {Connect: ":8443"}, {Connect: "127.0.0.1:0"}, {CA: "edge.crt"}, {CA: "/etc/../edge.crt"}} {
		b := tg
		b.Connect, b.CA = bad.Connect, bad.CA
		if b.Validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}
