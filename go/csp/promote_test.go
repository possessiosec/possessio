// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

var t0 = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)

func day(n float64) time.Time { return t0.Add(time.Duration(n * 24 * float64(time.Hour))) }

// learnerOf feeds a route that learned a CDN and one script on day 0, with enough clients.
func learnerOf(extra ...Event) *Learner {
	l := NewLearner()
	for _, e := range append([]Event{
		{Time: day(0), Event: "csp.inventory", App: "intranet", Route: "/", Items: []Item{{KindScriptSrc, "https://cdn.example.org"}}},
		{Time: day(0.5), Event: "script.seen", App: "intranet", Route: "/", Path: "/js/menu.js", Digest: Digest([]byte("menu()"))},
		{Time: day(1), Event: "csp.route.clients", App: "intranet", Route: "/", Count: 50},
	}, extra...) {
		l.Add(e)
	}
	return l
}

func route(t *testing.T, p *Policy, prefix string) *Route {
	t.Helper()
	_, r := p.Lookup("app.example.com", prefix)
	if r == nil {
		t.Fatalf("no route %s", prefix)
	}
	return r
}

func reparse(t *testing.T, p *Policy) *Policy {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return mustPolicy(t, string(b))
}

// ST-652: BK-CP80..CP82. Outside an attack the route waits for the whole clean window, then enforces by itself.
func TestPromoteAfterCleanWindow(t *testing.T) {
	cur := mustPolicy(t, policyJSON(""))
	if cur.Auto.MinDays != 14 || cur.Auto.QuietDays != 7 || cur.Auto.MinClients != 50 || route(t, cur, "/").Promote != "auto" {
		t.Fatalf("defaults: %+v", cur.Auto)
	}
	l := learnerOf()
	for _, tc := range []struct {
		now  time.Time
		want string
	}{{day(13), "less than 14 days"}, {day(15), ""}} {
		pr, err := Promote(cur, l.Candidates(), nil, false, tc.now)
		if err != nil {
			t.Fatal(err)
		}
		st := pr.States[0]
		if tc.want != "" {
			if pr.Next != nil || st.State != StateWaiting || !strings.Contains(st.Reason, tc.want) || !st.ReadyAt.Equal(day(14)) {
				t.Fatalf("%v: %+v", tc.now, st)
			}
			continue
		}
		if pr.Next == nil || st.State != StatePromoted || !strings.Contains(pr.Reason, "clean window") {
			t.Fatalf("%+v", pr)
		}
		next := reparse(t, pr.Next)
		r := route(t, next, "/")
		if !strings.Contains(r.Enforce, "script-src 'self' https://cdn.example.org") || r.ReportOnly != "" ||
			r.Scripts.Mode != ScriptEnforce || r.Scripts.Approved["/js/menu.js"][0] != Digest([]byte("menu()")) {
			t.Fatalf("%+v", r)
		}
		if route(t, next, "/secure/").Enforce != route(t, cur, "/secure/").Enforce {
			t.Fatal("an enforced route is left as it is")
		}
	}
	// a new source on day 10 restarts the quiet period; few clients and breakers keep it waiting or blocked
	late := learnerOf(Event{Time: day(10), Event: "csp.inventory", App: "intranet", Route: "/", Items: []Item{{KindImgSrc, "https://img.example.org"}}})
	if pr, _ := Promote(cur, late.Candidates(), nil, false, day(15)); pr.Next != nil || !strings.Contains(pr.States[0].Reason, "changed in the last 7 days") || !pr.States[0].ReadyAt.Equal(day(17)) {
		t.Fatalf("%+v", pr.States[0])
	}
	few := NewLearner()
	few.Add(Event{Time: day(0), Event: "csp.inventory", App: "intranet", Route: "/", Items: []Item{{KindImgSrc, "https://img.example.org"}}})
	if pr, _ := Promote(cur, few.Candidates(), nil, false, day(30)); pr.Next != nil || !strings.Contains(pr.States[0].Reason, "fewer than 50") {
		t.Fatalf("%+v", pr.States[0])
	}
	brk := learnerOf(Event{Time: day(0), Event: "csp.inventory", App: "intranet", Route: "/", Items: []Item{{KindHandler, "onclick"}}})
	if pr, _ := Promote(cur, brk.Candidates(), nil, false, day(30)); pr.Next != nil || pr.States[0].State != StateBlocked {
		t.Fatalf("%+v", pr.States[0])
	}
	two := learnerOf(Event{Time: day(1), Event: "script.seen", App: "intranet", Route: "/", Path: "/js/menu.js", Digest: Digest([]byte("other()"))})
	if pr, _ := Promote(cur, two.Candidates(), nil, false, day(30)); pr.Next != nil || pr.States[0].State != StateBlocked {
		t.Fatalf("conflicting digests block: %+v", pr.States[0])
	}
	// manual waits for an operator whatever happens
	man := mustPolicy(t, strings.Replace(policyJSON(""), `"learn":true,`, `"learn":true,"promote":"manual",`, 1))
	if pr, _ := Promote(man, l.Candidates(), l.Candidates(), true, day(30)); pr.Next != nil || pr.States[0].State != StateManual {
		t.Fatalf("%+v", pr.States[0])
	}
}

// ST-653: BK-CP83. Under attack the route enforces at once, without what appeared since shortly before the attack.
func TestPromoteUnderAttack(t *testing.T) {
	cur := mustPolicy(t, policyJSON(""))
	attack := day(3)
	l := learnerOf(
		Event{Time: attack.Add(-10 * time.Minute), Event: "csp.inventory", App: "intranet", Route: "/", Items: []Item{{KindScriptSrc, "https://evil.example.net"}}},
		Event{Time: attack.Add(5 * time.Minute), Event: "script.seen", App: "intranet", Route: "/", Path: "/js/menu.js", Digest: Digest([]byte("steal()"))},
	)
	cut := l.CandidatesAt(attack.Add(-cur.Auto.Lookback()))
	pr, err := Promote(cur, l.Candidates(), cut, true, attack)
	if err != nil || pr.Next == nil || pr.States[0].State != StatePromoted || !strings.Contains(pr.States[0].Reason, "2 item(s)") {
		t.Fatalf("%v %+v", err, pr)
	}
	r := route(t, reparse(t, pr.Next), "/")
	if strings.Contains(r.Enforce, "evil") || !strings.Contains(r.Enforce, "cdn.example.org") || len(r.Scripts.Approved["/js/menu.js"]) != 1 {
		t.Fatalf("%+v", r)
	}
	// nothing learned: the same-origin baseline
	pr, _ = Promote(cur, nil, nil, true, attack)
	if r := route(t, reparse(t, pr.Next), "/"); r.Enforce != Baseline() || !strings.Contains(pr.States[0].Reason, "baseline") {
		t.Fatalf("%+v", r)
	}
}

// ST-655: BK-CP90. Only refusals of an enforced protection and changed approved scripts become indicators.
func TestDetector(t *testing.T) {
	d := NewDetector()
	v := func(disp, blocked string, n int) Event {
		return Event{Time: day(1), Event: "csp.violation.repeat", Count: n, Violation: &Violation{Document: "/conta", Directive: "script-src-elem", Blocked: blocked, Disposition: disp}}
	}
	d.Add(v("report", "https://learning.example.org", 100))
	d.Add(v("enforce", "chrome-extension://abc", 100))
	d.Add(v("enforce", "https://skimmer.example.net", 4))
	d.Add(Event{Time: day(1), Event: "script.changed", App: "intranet", Path: "/js/app.js", Digest: Digest([]byte("x"))})
	got := d.Ready()
	if len(got) != 1 || got[0].Kind != "script-digest" || got[0].Reason != "approved-script-changed" {
		t.Fatalf("%+v", got)
	}
	d.Add(v("enforce", "https://skimmer.example.net", 1))
	got = d.Ready()
	if len(got) != 1 || got[0].Value != "https://skimmer.example.net" || got[0].Count != 5 || got[0].Directive != "script-src" {
		t.Fatalf("%+v", got)
	}
	if len(d.Ready()) != 0 {
		t.Fatal("handed out once")
	}
	b, _ := json.Marshal(got)
	for _, leak := range []string{"intranet", "/conta", "/js/app.js"} {
		if bytes.Contains(b, []byte(leak)) {
			t.Fatalf("indicator carries %q: %s", leak, b)
		}
	}
}

// BK-CP92: a script on the central's list is refused on routes that check scripts, monitor included.
func TestDeniedScript(t *testing.T) {
	raw := strings.Replace(policyJSON(""), `{"version":1,`, `{"version":1,"deniedScripts":["`+Digest([]byte("steal()"))+`"],`, 1)
	var buf bytes.Buffer
	c := client(t, NewExtProc(mustPolicy(t, raw), WriterSink(&buf)))
	r := &rig{t: t, c: c, log: &buf}
	run := func(path, body string) *extprocv3.ProcessingResponse {
		st := r.open()
		r.roundtrip(st, reqH(true, ":method", "GET", ":path", path, ":authority", "app.example.com"))
		resp := r.roundtrip(st, respH(false, ":status", "200", "content-type", "text/javascript"))
		if resp.GetModeOverride().GetResponseBodyMode() != extprocfilterv3.ProcessingMode_BUFFERED {
			t.Fatalf("buffered while the list is not empty: %v", resp)
		}
		return r.roundtrip(st, respB(body, true))
	}
	if resp := run("/js/menu.js", "steal()"); resp.GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("denied refused in monitor: %v", resp)
	}
	if resp := run("/js/menu.js", "menu()"); resp.GetResponseBody() == nil {
		t.Fatalf("monitor still passes the rest: %v", resp)
	}
	if ev := r.events(); ev[0].Event != "script.denied" || !ev[0].Refused {
		t.Fatalf("%+v", ev)
	}
	for _, bad := range []string{`"deniedScripts":["x"],`, `"auto":{"minDays":3},`, `"auto":{"minClients":1},`} {
		if _, err := ParsePolicy([]byte(strings.Replace(policyJSON(""), `{"version":1,`, `{"version":1,`+bad, 1))); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	if _, err := ParsePolicy([]byte(strings.Replace(policyJSON(""), `"learn":true,`, `"learn":true,"promote":"later",`, 1))); err == nil {
		t.Fatal("accepted promote later")
	}
	p := mustPolicy(t, policyJSON(""))
	next, err := WithDenied(p, []string{Digest([]byte("a")), "junk", Digest([]byte("a"))})
	if err != nil || next == nil || len(next.DeniedScripts) != 1 {
		t.Fatalf("%v %+v", err, next)
	}
	if again, _ := WithDenied(reparse(t, next), []string{Digest([]byte("a"))}); again != nil {
		t.Fatal("nothing new, no new version")
	}
}

// BK-CP81: the route clients milestone is written once, when the threshold is reached.
func TestRouteClientsMilestone(t *testing.T) {
	raw := strings.Replace(policyJSON(""), `{"version":1,`, `{"version":1,"auto":{"minClients":10},`, 1)
	var buf bytes.Buffer
	r := &rig{t: t, c: client(t, NewExtProc(mustPolicy(t, raw), WriterSink(&buf))), log: &buf}
	for i := 0; i < 12; i++ {
		st := r.open()
		r.roundtrip(st, reqH(true, ":method", "GET", ":path", "/", ":authority", "app.example.com", "x-forwarded-for", "198.51.100."+string(rune('a'+i))))
		r.roundtrip(st, respH(true, ":status", "200", "content-type", "text/html"))
	}
	n := 0
	for _, e := range r.events() {
		if e.Event == "csp.route.clients" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("milestones: %d", n)
	}
}

// BK-CP85: the follower reads <file>.1 first, only new complete lines after, and follows a rotation.
func TestFollower(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csp.jsonl")
	line := func(ev string) string { return `{"t":"2026-03-02T09:00:00Z","event":"` + ev + `"}` + "\n" }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(path+".1", []byte(line("a")), 0o600))
	must(os.WriteFile(path, []byte(line("b")+`{"t":"2026`), 0o600))
	f := Follower{Path: path}
	var got []string
	next := func() {
		must(f.Next(func(e Event) { got = append(got, e.Event) }))
	}
	next()
	fh, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_WRONLY, 0o600)
	must(err)
	_, err = fh.WriteString(`-03-02T09:00:00Z","event":"c"}` + "\n" + line("d"))
	must(err)
	must(fh.Close())
	next()
	// rotation: d was read, e is appended to the old file before the rename, f goes to the new one
	fh, err = os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_WRONLY, 0o600)
	must(err)
	_, err = fh.WriteString(line("e"))
	must(err)
	must(fh.Close())
	must(os.Rename(path, path+".1"))
	must(os.WriteFile(path, []byte(line("f")), 0o600))
	next()
	next()
	if strings.Join(got, "") != "abcdef" {
		t.Fatalf("%q", got)
	}
}

// BK-CP83: a zero lookback is a real value, not the default; BK-CP46: a reflected handler is not learned, so an
// attacker cannot hold the automatic promotion back with a crafted link.
func TestLookbackAndReflectedHandler(t *testing.T) {
	zero := mustPolicy(t, strings.Replace(policyJSON(""), `{"version":1,`, `{"version":1,"auto":{"attackLookbackMinutes":0},`, 1))
	if zero.Auto.Lookback() != 0 || mustPolicy(t, policyJSON("")).Auto.Lookback() != time.Hour {
		t.Fatalf("lookback: %v", zero.Auto.Lookback())
	}
	if _, err := ParsePolicy([]byte(strings.Replace(policyJSON(""), `{"version":1,`, `{"version":1,"auto":{"attackLookbackMinutes":1441},`, 1))); err == nil {
		t.Fatal("lookback over a day accepted")
	}
	target := DecodeTarget("/search?q=" + "%3Cimg%20src%3Dx%20onerror%3D%22window.xss2%3D1%22%3E")
	items := InventoryOf([]byte(`<html><img src=x onerror="window.xss2=1"><button onclick="menu()">m</button></html>`), "app.example.com", 1<<20, target)
	for _, it := range items {
		if it.Kind == KindHandler && it.Value == "onerror" {
			t.Fatalf("reflected handler learned: %+v", items)
		}
	}
	found := false
	for _, it := range items {
		found = found || (it.Kind == KindHandler && it.Value == "onclick")
	}
	if !found {
		t.Fatalf("the page's own handler is still seen: %+v", items)
	}
}
