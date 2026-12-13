// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rollout

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeSwitch struct {
	calls []string
	fail  string
}

func (f *fakeSwitch) do(s string) error {
	f.calls = append(f.calls, s)
	if f.fail != "" && strings.HasPrefix(s, f.fail) {
		return errors.New("falhou")
	}
	return nil
}
func (f *fakeSwitch) StartCanary(_ context.Context, r Release) error {
	return f.do("canary " + r.Version)
}
func (f *fakeSwitch) SetWeight(_ context.Context, r Release, p int) error {
	return f.do("weight " + r.Version + " " + itoa(p))
}
func (f *fakeSwitch) Promote(_ context.Context, r Release) error { return f.do("promote " + r.Version) }
func (f *fakeSwitch) Rollback(_ context.Context, to, from Release) error {
	return f.do("rollback " + to.Version + " from " + from.Version)
}

func itoa(i int) string { return fmt.Sprintf("%03d", i) }

func rel(v string) Release {
	h := sha256.Sum256([]byte(v))
	return Release{Version: v, Digest: "sha256:" + hex.EncodeToString(h[:])}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newGuard(t *testing.T) (*Guard, *fakeSwitch, *clock) {
	t.Helper()
	sw := &fakeSwitch{}
	g, err := Open(t.TempDir(), Policy{Stages: []int{5, 100}, StageMin: time.Minute, Observe: time.Hour}, sw, rel("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	g.Now = c.now
	return g, sw, c
}

func st(name, role, side string, n, errs, bad int, p99 time.Duration) Stats {
	return Stats{Target: Target{Name: name, Role: role, Side: side}, Samples: n, Errors: errs,
		ErrorRate: float64(errs) / float64(max(n, 1)), P99: p99, ConsecutiveBad: bad}
}

func healthy() []Stats {
	return []Stats{
		st("app", RoleApp, SideStable, 50, 0, 0, 40*time.Millisecond),
		st("app-c", RoleApp, SideCanary, 50, 0, 0, 45*time.Millisecond),
		st("gate-c", RoleGate, SideCanary, 50, 0, 0, 5*time.Millisecond),
	}
}

func types(ev []Event) string {
	var s []string
	for _, e := range ev {
		s = append(s, e.Type)
	}
	return strings.Join(s, ",")
}

// BK-OP30/31: canary, stages, promotion, observation, stable.
func TestHappyPath(t *testing.T) {
	g, sw, c := newGuard(t)
	ctx := context.Background()
	if ev := g.Offer(ctx, rel("1.1.0"), nil, healthy()); types(ev) != "canary-started" {
		t.Fatalf("%+v", ev)
	}
	if ev := g.Tick(ctx, healthy()); ev != nil {
		t.Fatalf("avançou antes do tempo: %+v", ev)
	}
	c.t = c.t.Add(time.Minute)
	if ev := g.Tick(ctx, healthy()); types(ev) != "advanced" || ev[0].Percent != 100 {
		t.Fatalf("%+v", ev)
	}
	c.t = c.t.Add(time.Minute)
	if ev := g.Tick(ctx, healthy()); types(ev) != "promoted" {
		t.Fatalf("%+v", ev)
	}
	if g.State().Current.Version != "1.1.0" || g.State().Previous[0].Version != "1.0.0" {
		t.Fatalf("%+v", g.State())
	}
	promoted := []Stats{st("app", RoleApp, SideStable, 50, 0, 0, 45*time.Millisecond)}
	c.t = c.t.Add(time.Hour)
	if ev := g.Tick(ctx, promoted); types(ev) != "stable" {
		t.Fatalf("%+v", ev)
	}
	want := "canary 1.1.0,weight 1.1.0 005,weight 1.1.0 100,promote 1.1.0"
	if strings.Join(sw.calls, ",") != want {
		t.Fatalf("%v", sw.calls)
	}
}

// BK-OP32: protected app down on the canary rolls back at once and marks bad;
// the bad version is refused afterwards (BK-OP34) and persisted.
func TestAppDownRollsBackAndMarksBad(t *testing.T) {
	g, sw, _ := newGuard(t)
	ctx := context.Background()
	g.Offer(ctx, rel("1.1.0"), nil, healthy())
	down := healthy()
	down[1] = st("app-c", RoleApp, SideCanary, 5, 3, 3, 0)
	ev := g.Tick(ctx, down)
	if types(ev) != "rollback,marked-bad" || ev[0].Reason != "aplicação protegida fora do ar" || ev[0].To != "1.0.0" {
		t.Fatalf("%+v", ev)
	}
	if g.State().Phase != PhaseIdle || g.State().Current.Version != "1.0.0" {
		t.Fatalf("%+v", g.State())
	}
	if ev := g.Offer(ctx, rel("1.1.0"), nil, healthy()); types(ev) != "refused" || !strings.Contains(ev[0].Reason, "ruim") {
		t.Fatalf("%+v", ev)
	}
	g2, err := Open(g.Dir, Policy{}, sw, rel("9.9.9"))
	if err != nil || !g2.IsBad(rel("1.1.0")) || g2.State().Current.Version != "1.0.0" {
		t.Fatalf("estado não persistiu: %v %+v", err, g2.State())
	}
	fi, _ := os.Stat(filepath.Join(g.Dir, "bad.json"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("bad.json %v", fi.Mode())
	}
}

// BK-OP32: error rate and latency regressions roll back; small ones do not.
func TestRegressions(t *testing.T) {
	g, _, _ := newGuard(t)
	s := healthy()
	s[1] = st("app-c", RoleApp, SideCanary, 50, 2, 0, 45*time.Millisecond) // 4% vs 0%
	if v := g.Judge(s, SideCanary); v.Healthy || v.Reason != "taxa de erro subiu" {
		t.Fatalf("%+v", v)
	}
	s[1] = st("app-c", RoleApp, SideCanary, 50, 1, 0, 45*time.Millisecond) // 2%: at the limit
	if v := g.Judge(s, SideCanary); !v.Healthy {
		t.Fatalf("%+v", v)
	}
	s[1] = st("app-c", RoleApp, SideCanary, 50, 0, 0, 200*time.Millisecond)
	if v := g.Judge(s, SideCanary); v.Healthy || v.Reason != "latência subiu" {
		t.Fatalf("%+v", v)
	}
	s[1] = st("app-c", RoleApp, SideCanary, 50, 0, 0, 80*time.Millisecond) // 2x but only +40ms
	if v := g.Judge(s, SideCanary); !v.Healthy {
		t.Fatalf("%+v", v)
	}
	s[2] = st("gate-c", RoleGate, SideCanary, 3, 3, 3, 0)
	if v := g.Judge(s, SideCanary); v.Healthy || v.Reason != "gate sem responder" {
		t.Fatalf("%+v", v)
	}
}

// BK-OP33: after promotion, a regression against the baseline returns to N-1.
func TestRollbackDuringObservation(t *testing.T) {
	g, sw, c := newGuard(t)
	ctx := context.Background()
	g.Offer(ctx, rel("1.1.0"), nil, healthy())
	c.t = c.t.Add(time.Minute)
	g.Tick(ctx, healthy())
	c.t = c.t.Add(time.Minute)
	g.Tick(ctx, healthy())
	edgeDown := []Stats{st("edge", RoleEdge, SideStable, 10, 4, 4, 0)}
	ev := g.Tick(ctx, edgeDown)
	if types(ev) != "rollback,marked-bad" || ev[0].Reason != "borda sem responder" {
		t.Fatalf("%+v", ev)
	}
	if sw.calls[len(sw.calls)-1] != "rollback 1.0.0 from 1.1.0" || g.State().Current.Version != "1.0.0" {
		t.Fatalf("%v %+v", sw.calls, g.State())
	}
}

// BK-OP30, BK-OP03: anti-downgrade, one update at a time, capacity defers.
func TestOfferRules(t *testing.T) {
	g, _, _ := newGuard(t)
	ctx := context.Background()
	if ev := g.Offer(ctx, rel("1.0.0"), nil, nil); types(ev) != "refused" {
		t.Fatal("mesma versão aceita")
	}
	if ev := g.Offer(ctx, rel("0.9.0"), nil, nil); types(ev) != "refused" {
		t.Fatal("downgrade aceito")
	}
	capNo := func([]string) (bool, string) { return false, "faltam 512 MiB de memória" }
	if ev := g.Offer(ctx, rel("1.1.0"), capNo, nil); types(ev) != "deferred" || ev[0].Reason != "faltam 512 MiB de memória" {
		t.Fatalf("%+v", ev)
	}
	if g.State().Phase != PhaseIdle {
		t.Fatal("adiado mas começou")
	}
	g.Offer(ctx, rel("1.1.0"), nil, nil)
	if ev := g.Offer(ctx, rel("1.2.0"), nil, nil); types(ev) != "refused" {
		t.Fatal("duas atualizações ao mesmo tempo")
	}
	if ev := g.Offer(ctx, Release{Version: "1.3.0", Digest: "sha256:zz"}, nil, nil); types(ev) != "refused" {
		t.Fatal("digest inválido aceito")
	}
}

// With N-1 also bad, rollback goes to N-2; with none good, it stays and asks
// for a human.
func TestRollbackSkipsBadAndGivesUp(t *testing.T) {
	g, _, c := newGuard(t)
	ctx := context.Background()
	g.st.Previous = []Release{rel("0.9.0"), rel("0.8.0")}
	g.bad = []Bad{{Version: "0.9.0", Digest: rel("0.9.0").Digest}}
	g.st.Phase = PhaseObserving
	g.st.ObserveUntil = c.t.Add(time.Hour)
	ev := g.Tick(ctx, []Stats{st("app", RoleApp, SideStable, 3, 3, 3, 0)})
	if ev[0].To != "0.8.0" {
		t.Fatalf("%+v", ev)
	}
	g.st.Previous = nil
	g.st.Phase = PhaseObserving
	ev = g.Tick(ctx, []Stats{st("app", RoleApp, SideStable, 3, 3, 3, 0)})
	if types(ev) != "marked-bad,rollback-impossible" {
		t.Fatalf("%+v", ev)
	}
	// Held: no more ticks act, no offer starts, until an operator resumes.
	if ev := g.Tick(ctx, []Stats{st("app", RoleApp, SideStable, 3, 3, 3, 0)}); ev != nil {
		t.Fatalf("agiu em retenção: %+v", ev)
	}
	if ev := g.Offer(ctx, rel("2.0.0"), nil, nil); types(ev) != "refused" {
		t.Fatal("aceitou candidato em retenção")
	}
	if g.Resume(g.State().Current) == nil {
		t.Fatal("liberou com versão ruim")
	}
	if err := g.Resume(rel("0.7.0")); err != nil || g.State().Phase != PhaseIdle {
		t.Fatal(err)
	}
}

// A failed switch during rollback is reported, never silent.
func TestRollbackSwitchFailure(t *testing.T) {
	g, sw, _ := newGuard(t)
	ctx := context.Background()
	g.Offer(ctx, rel("1.1.0"), nil, healthy())
	sw.fail = "rollback"
	s := healthy()
	s[1] = st("app-c", RoleApp, SideCanary, 3, 3, 3, 0)
	if ev := g.Tick(ctx, s); types(ev) != "rollback,marked-bad,rollback-impossible" {
		t.Fatalf("%+v", ev)
	}
}

func TestProberAndWindow(t *testing.T) {
	code := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
	defer srv.Close()
	p, err := NewProber(nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "app", Role: RoleApp, Side: SideStable, URL: srv.URL}
	if err := tg.Validate(); err != nil {
		t.Fatal(err)
	}
	w := NewWindow(time.Hour, 100)
	for i := 0; i < 5; i++ {
		w.Add(tg, p.Probe(context.Background(), tg))
	}
	code = 502
	for i := 0; i < 3; i++ {
		w.Add(tg, p.Probe(context.Background(), tg))
	}
	s := w.Stats()[0]
	if s.Samples != 8 || s.Errors != 3 || s.ConsecutiveBad != 3 || s.P99 <= 0 {
		t.Fatalf("%+v", s)
	}
	for _, bad := range []string{"ftp://x/", "http://user:pw@h/", "https:///x"} {
		if (Target{Name: "x", Role: RoleApp, Side: SideStable, URL: bad}).Validate() == nil {
			t.Errorf("aceitou %s", bad)
		}
	}
}

// BK-OP35: switching goes through request and result files; a refusal or a
// missing answer is a failure, never silence.
func TestFileSwitcher(t *testing.T) {
	d := t.TempDir()
	f := FileSwitcher{Dir: d, Timeout: 2 * time.Second, Poll: 10 * time.Millisecond}
	answer := func(ok bool) {
		go func() {
			for i := 0; i < 200; i++ {
				es, _ := os.ReadDir(d)
				for _, e := range es {
					var seq int64
					if _, err := fmt.Sscanf(e.Name(), "request-%d.json", &seq); err == nil {
						var req SwitchRequest
						_ = readJSON(filepath.Join(d, e.Name()), &req)
						_ = os.Remove(filepath.Join(d, e.Name()))
						_ = writeJSON(filepath.Join(d, fmt.Sprintf("result-%d.json", seq)), SwitchResult{Seq: seq, OK: ok && req.Percent == 25, Error: "docker: falhou"})
						return
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	ctx := context.Background()
	answer(true)
	if err := f.SetWeight(ctx, rel("1.1.0"), 25); err != nil {
		t.Fatal(err)
	}
	answer(false)
	if err := f.Rollback(ctx, rel("1.0.0"), rel("1.1.0")); err == nil || !strings.Contains(err.Error(), "docker: falhou") {
		t.Fatalf("recusa engolida: %v", err)
	}
	f.Timeout = 50 * time.Millisecond
	if err := f.Promote(ctx, rel("1.1.0")); err == nil || !strings.Contains(err.Error(), "sem resposta") {
		t.Fatalf("silêncio aceito: %v", err)
	}
	if es, _ := os.ReadDir(d); len(es) != 0 {
		t.Fatalf("sobrou pedido: %v", es)
	}
}

// In-place (one Compose host): one stage of 100 %, and the candidate is
// judged on the stable-side probes against the baseline taken before the
// switch. A worse error rate after the switch rolls back to the previous
// version for real and marks the candidate bad; the same offer is refused.
func TestInPlace(t *testing.T) {
	sw := &fakeSwitch{}
	g, err := Open(t.TempDir(), Policy{StageMin: time.Minute, Observe: time.Hour, InPlace: true, Stages: []int{1, 50}}, sw, rel("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	g.Now = c.now
	ctx := context.Background()
	before := []Stats{st("app", RoleApp, SideStable, 50, 0, 0, 40*time.Millisecond)}
	if ev := g.Offer(ctx, rel("1.1.0"), nil, before); types(ev) != "canary-started" || ev[0].Percent != 100 {
		t.Fatalf("%+v", ev)
	}
	worse := []Stats{st("app", RoleApp, SideStable, 50, 10, 0, 40*time.Millisecond)}
	if ev := g.Tick(ctx, worse); types(ev) != "rollback,marked-bad" || ev[0].To != "1.0.0" {
		t.Fatalf("%+v", ev)
	}
	want := "canary 1.1.0,weight 1.1.0 100,rollback 1.0.0 from 1.1.0"
	if strings.Join(sw.calls, ",") != want {
		t.Fatalf("%v", sw.calls)
	}
	if ev := g.Offer(ctx, rel("1.1.0"), nil, before); types(ev) != "refused" {
		t.Fatalf("%+v", ev)
	}
	// A good candidate goes 100 % at once, then promotes after StageMin.
	if ev := g.Offer(ctx, rel("1.2.0"), nil, before); types(ev) != "canary-started" {
		t.Fatalf("%+v", ev)
	}
	c.t = c.t.Add(time.Minute)
	if ev := g.Tick(ctx, before); types(ev) != "promoted" {
		t.Fatalf("%+v", ev)
	}
}
