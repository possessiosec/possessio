// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/csp"
	"possessiosec.com/possessio/go/internal/handover"
)

func TestPlanListen(t *testing.T) {
	if err := planListen("127.0.0.1:9193", tlsFlags{}); err != nil {
		t.Fatal(err)
	}
	if err := planListen("0.0.0.0:9193", tlsFlags{}); err == nil {
		t.Fatal("clear text off loopback refused")
	}
	if err := planListen("0.0.0.0:9193", tlsFlags{cert: "c", key: "k", clientCA: "ca", callers: "envoy"}); err == nil {
		t.Fatal("callers must be SPIFFE IDs")
	}
	if err := planListen("0.0.0.0:9193", tlsFlags{cert: "c", key: "k", clientCA: "ca", callers: "spiffe://edge/envoy"}); err != nil {
		t.Fatal(err)
	}
}

const pol = `{"version":1,"apps":[{"id":"intranet","hosts":["app.example.com"],"routes":[
 {"prefix":"/","reportOnly":"default-src 'self'","learn":true,"scripts":{"mode":"monitor"}}]}]}`

func TestCandidateDraftIsApprovable(t *testing.T) {
	dir := t.TempDir()
	s := csp.Store{Dir: dir}
	if _, err := s.Approve([]byte(pol), "ana", "learning", time.Now()); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "csp.jsonl")
	sink, err := csp.OpenSink(log, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	sink.Write(csp.Event{Event: "csp.inventory", App: "intranet", Route: "/", Items: []csp.Item{{Kind: csp.KindScriptSrc, Value: "https://cdn.example.org"}}})
	sink.Write(csp.Event{Event: "script.seen", App: "intranet", Route: "/", Path: "/js/app.js", Digest: csp.Digest([]byte("a"))})
	sink.Write(csp.Event{Event: "csp.inventory", App: "other", Route: "/", Items: []csp.Item{{Kind: csp.KindScriptSrc, Value: "https://x.example"}}})
	_ = sink.Close()
	cs, err := candidates(log, "intranet")
	if err != nil || len(cs) != 1 || !strings.Contains(cs[0].Policy, "https://cdn.example.org") {
		t.Fatalf("%+v %v", cs, err)
	}
	cur, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	d := draft(cur, cs)
	if d.Apps[0].Routes[0].ReportOnly != cs[0].Policy || len(d.Apps[0].Routes[0].Scripts.Approved["/js/app.js"]) != 1 {
		t.Fatalf("%+v", d.Apps[0].Routes[0])
	}
	if cur.Apps[0].Routes[0].ReportOnly == cs[0].Policy {
		t.Fatal("the version in force is not changed by the draft")
	}
	raw, _ := jsonOf(d)
	f := filepath.Join(dir, "draft.json")
	if err := os.WriteFile(f, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Approve(raw, "ana", "candidate as report-only", time.Now()); err != nil || v != 2 {
		t.Fatal(v, err)
	}
}

// BK-OP64, ST-1222: /readyz only comes up once the ext_proc port is open and its certificate loaded. Before that the
// edge, which takes one good answer as healthy, would pick an instance that cannot answer or dies in the next step.
func TestReadyOnlyAfterTheServerCanAnswer(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	body = body[strings.Index(body, "\nfunc serve("):]
	body = body[:strings.Index(body, "\n}\n")]
	ready := strings.Index(body, "readyMux(leave")
	for _, before := range []string{`net.Listen("tcp", listen)`, "gate.ServerTLS("} {
		if i := strings.Index(body, before); i < 0 || ready < 0 || i > ready {
			t.Errorf("serve: /readyz starts before %s", before)
		}
	}
}

// BK-OP61: /readyz says ok while requests may come and 503 from the moment the process leaves.
func TestReadyzSaysWhenLeaving(t *testing.T) {
	d := handover.New(time.Second, time.Second)
	mux := readyMux(d, func() []any { return []any{"ok", 1} }, log.New(io.Discard, "", 0))
	get := func() (int, string) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return w.Code, w.Body.String()
	}
	if c, b := get(); c != http.StatusOK || b != "ok 1\n" {
		t.Fatalf("before: %d %q", c, b)
	}
	d.Stop()
	if c, _ := get(); c != http.StatusServiceUnavailable {
		t.Fatalf("leaving: %d", c)
	}
}
