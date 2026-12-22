// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/csp"
	"possessiosec.com/possessio/go/gate"
)

var day0 = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)

const autoPolicy = `{"version":1,"apps":[{"id":"intranet","hosts":["app.example.com"],"routes":[
 {"prefix":"/","reportOnly":"default-src 'self'","learn":true,"scripts":{"mode":"monitor"}}]}]}`

type autoRig struct {
	t                         *testing.T
	dir, events, state, paran string
}

func newAutoRig(t *testing.T, posture string) *autoRig {
	t.Helper()
	base := t.TempDir()
	r := &autoRig{t: t, dir: filepath.Join(base, "store"), events: filepath.Join(base, "csp.jsonl"), state: filepath.Join(base, "state")}
	if _, err := (csp.Store{Dir: r.dir}).Approve([]byte(autoPolicy), "ana", "first", day0); err != nil {
		t.Fatal(err)
	}
	if posture != "" {
		r.paran = filepath.Join(base, "l7")
		p := filepath.Join(r.paran, "current", "envoy", "possessio", "l7")
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "paranoia"), []byte(posture), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sink, err := csp.OpenSink(r.events, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []csp.Event{
		{Time: day0, Event: "csp.inventory", App: "intranet", Route: "/", Items: []csp.Item{{Kind: csp.KindScriptSrc, Value: "https://cdn.example.org"}}},
		{Time: day0, Event: "script.seen", App: "intranet", Route: "/", Path: "/js/menu.js", Digest: csp.Digest([]byte("menu()"))},
		{Time: day0, Event: "csp.route.clients", App: "intranet", Route: "/", Count: 50},
		{Time: day0, Event: "script.changed", App: "intranet", Route: "/", Path: "/js/menu.js", Digest: csp.Digest([]byte("steal()"))},
	} {
		sink.Write(e)
	}
	_ = sink.Close()
	return r
}

func (r *autoRig) run(cfg autoConfig, now time.Time) *autoRun {
	r.t.Helper()
	cfg.dir, cfg.events, cfg.state, cfg.postureRoot = r.dir, r.events, r.state, r.paran
	a, err := newAutoRun(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		r.t.Fatal(err)
	}
	a.now = func() time.Time { return now }
	a.tick(context.Background())
	return a
}

func (r *autoRig) status() autoStatus {
	r.t.Helper()
	var st autoStatus
	b, err := os.ReadFile(filepath.Join(r.state, "auto-status.json"))
	if err != nil || json.Unmarshal(b, &st) != nil {
		r.t.Fatalf("status: %v %s", err, b)
	}
	return st
}

// ST-652: BK-CP80..CP84. Outside an attack, the clean window promotes and is recorded as the automatic side.
func TestAutoCleanWindow(t *testing.T) {
	r := newAutoRig(t, "0")
	r.run(autoConfig{}, day0.AddDate(0, 0, 3))
	if st := r.status(); st.Version != 1 || st.Routes[0].State != csp.StateWaiting || st.UnderAttack || !st.PostureKnown || st.Subscription.Licensed {
		t.Fatalf("%+v", st)
	}
	r.run(autoConfig{}, day0.AddDate(0, 0, 15))
	st := r.status()
	if st.Version != 2 || !strings.Contains(st.LastAction, "clean window") {
		t.Fatalf("%+v", st)
	}
	h, err := csp.Store{Dir: r.dir}.History()
	if err != nil || h[len(h)-1].By != csp.AutoBy {
		t.Fatalf("%v %+v", err, h)
	}
	if _, err := os.Stat(filepath.Join(r.state, "indicators.pending.json")); err == nil {
		t.Fatal("no subscription: nothing classified or kept")
	}
}

// ST-1157: BK-CP86. With -propose nothing is promoted, the route shows as ready, and the store is only read.
func TestAutoProposes(t *testing.T) {
	r := newAutoRig(t, "0")
	before := snapshot(t, r.dir)
	r.run(autoConfig{propose: true}, day0.AddDate(0, 0, 15))
	if st := r.status(); st.Version != 1 || st.Routes[0].State != csp.StateReady || st.LastAction != "" || st.LastError != "" {
		t.Fatalf("%+v", st)
	}
	if after := snapshot(t, r.dir); after != before {
		t.Fatalf("store written with -propose:\n%s\n%s", before, after)
	}
}

// snapshot is every file of the store with its content: equal before and after means the store was only read.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	var b strings.Builder
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(root.FS(), p)
		b.WriteString(p + "\n" + string(raw) + "\n")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// ST-1157: BK-CP86. What an operator undid does not come back in the next round, until an operator approves again.
func TestAutoRespectsRollback(t *testing.T) {
	r := newAutoRig(t, "0")
	now := day0.AddDate(0, 0, 15)
	r.run(autoConfig{}, now)
	store := csp.Store{Dir: r.dir}
	if _, err := store.Rollback("ana", "broke the menu", now); err != nil {
		t.Fatal(err)
	}
	r.run(autoConfig{}, now.Add(time.Minute))
	if st := r.status(); st.Version != 1 || st.Routes[0].State != csp.StateReady || !strings.Contains(st.Routes[0].Reason, "operator undid") {
		t.Fatalf("%+v", st)
	}
	if _, err := store.Approve([]byte(autoPolicy), "ana", "try again", now); err != nil {
		t.Fatal(err)
	}
	r.run(autoConfig{}, now.Add(2*time.Minute))
	if st := r.status(); st.Routes[0].State != csp.StatePromoted {
		t.Fatalf("%+v", st)
	}
}

// ST-653, ST-654: BK-CP83. Under attack (posture read from the l7 runtime layer) the route enforces in the first round.
func TestAutoUnderAttack(t *testing.T) {
	r := newAutoRig(t, "100")
	r.run(autoConfig{}, day0.Add(time.Hour))
	st := r.status()
	if !st.UnderAttack || st.Version != 2 || !strings.Contains(st.LastAction, "under attack") {
		t.Fatalf("%+v", st)
	}
	p, err := csp.Store{Dir: r.dir}.Current()
	if err != nil {
		t.Fatal(err)
	}
	if _, rt := p.Lookup("app.example.com", "/"); rt.Enforce == "" || rt.Scripts.Mode != csp.ScriptEnforce {
		t.Fatalf("%+v", rt)
	}
}

// ST-1160: BK-CP83. A posture never written (the gate still starting) is not an attack; one that disappears is.
func TestAutoPostureNotWrittenYet(t *testing.T) {
	r := newAutoRig(t, "0")
	f := filepath.Join(r.paran, "current", "envoy", "possessio", "l7", "paranoia")
	if err := os.Rename(f, f+".x"); err != nil {
		t.Fatal(err)
	}
	r.run(autoConfig{}, day0.Add(time.Hour))
	if st := r.status(); st.UnderAttack || st.PostureKnown || st.Version != 1 {
		t.Fatalf("%+v", st)
	}
	if err := os.Rename(f+".x", f); err != nil {
		t.Fatal(err)
	}
	a := r.run(autoConfig{}, day0.Add(time.Hour))
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	// The layer is read at most once a second on the run's clock: an hour later it is read again, with no wait.
	a.now = func() time.Time { return day0.Add(2 * time.Hour) }
	a.tick(context.Background())
	if st := r.status(); !st.UnderAttack || st.Version != 2 {
		t.Fatalf("%+v", st)
	}
}

// ST-655, ST-656: BK-CP90..CP93. With the license token the indicators go to the central (and nothing else), and
// the central's list becomes a new version.
func TestAutoSubscription(t *testing.T) {
	var mu sync.Mutex
	var gotBody, gotLicense string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		mu.Lock()
		gotBody, gotLicense = string(b), req.Header.Get("possessio-license")
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	r := newAutoRig(t, "")
	base := filepath.Dir(r.dir)
	ca := filepath.Join(base, "central-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	lic := filepath.Join(base, "license.jws")
	if err := os.WriteFile(lic, []byte("aaa.bbb.ccc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	feed := filepath.Join(base, "feed.json")
	if err := os.WriteFile(feed, []byte(`{"v":1,"deniedScripts":["`+csp.Digest([]byte("steal()"))+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.run(autoConfig{licenseFile: lic, centralURL: srv.URL + "/v1/indicators", feed: feed, central: gate.TLSFiles{CA: ca}}, day0.Add(time.Hour))
	st := r.status()
	mu.Lock()
	defer mu.Unlock()
	if gotLicense != "aaa.bbb.ccc" || !strings.Contains(gotBody, `"approved-script-changed"`) || strings.Contains(gotBody, "intranet") || strings.Contains(gotBody, "/js/") {
		t.Fatalf("central got %q %s", gotLicense, gotBody)
	}
	if !st.Subscription.Licensed || st.Subscription.Sent != 1 || st.Subscription.Pending != 0 || st.Version != 2 || st.Subscription.Denied != 1 || st.LastError != "" || st.Subscription.LastError != "" {
		t.Fatalf("%+v", st)
	}
	p, err := csp.Store{Dir: r.dir}.Current()
	if err != nil || !p.Denied(csp.Digest([]byte("steal()"))) {
		t.Fatalf("central list in force: %v", err)
	}
	if _, err := readFeed(filepath.Join(base, "nope")); err == nil {
		t.Fatal("missing feed")
	}
	if err := os.WriteFile(feed, []byte(`{"v":1,"deniedScripts":[],"extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readFeed(feed); err == nil {
		t.Fatal("unknown field accepted")
	}
}

// ST-1157: BK-CP86, BK-CP92. With -propose the central's list is only proposed too: the store is not written and
// the console shows how many digests wait for an operator's approval.
func TestAutoProposesCentralList(t *testing.T) {
	r := newAutoRig(t, "")
	base := filepath.Dir(r.dir)
	lic := filepath.Join(base, "license.jws")
	feed := filepath.Join(base, "feed.json")
	if err := os.WriteFile(lic, []byte("aaa.bbb.ccc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(feed, []byte(`{"v":1,"deniedScripts":["`+csp.Digest([]byte("steal()"))+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, r.dir)
	r.run(autoConfig{propose: true, licenseFile: lic, feed: feed}, day0.Add(time.Hour))
	st := r.status()
	if st.Version != 1 || st.Subscription.Proposed != 1 || st.Subscription.Denied != 0 || st.Subscription.LastError != "" || st.LastAction != "" {
		t.Fatalf("%+v", st)
	}
	if after := snapshot(t, r.dir); after != before {
		t.Fatal("store written with -propose")
	}
}
