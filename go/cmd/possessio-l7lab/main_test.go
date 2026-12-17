// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPercentile(t *testing.T) {
	v := []float64{5, 1, 4, 2, 3, 6, 7, 8, 9, 10}
	for p, want := range map[float64]float64{50: 5, 95: 10, 99: 10, 10: 1} {
		if got := percentile(v, p); got != want {
			t.Errorf("p%v = %v, want %v", p, got, want)
		}
	}
	if percentile(nil, 99) != 0 {
		t.Fatal("empty")
	}
}

func TestPoolAddrIsStableAndDistinct(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		a := poolAddr(i)
		if seen[a] {
			t.Fatalf("%d repeats %s", i, a)
		}
		seen[a] = true
	}
	if poolAddr(0) != "10.200.0.1" {
		t.Fatal(poolAddr(0))
	}
}

func TestLegacyServesAtMostPoolAtOnce(t *testing.T) {
	var cur, peak atomic.Int32
	inner := newLegacy(2, 20*time.Millisecond, 0)
	slots := make(chan struct{}, 2)
	probe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slots <- struct{}{}
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		burn(5 * time.Millisecond)
		cur.Add(-1)
		<-slots
	})
	srv := httptest.NewServer(probe)
	defer srv.Close()
	r := runLoad(context.Background(), loadConfig{Target: useTestServer(t, srv.URL), Path: "api-x", Method: "GET", C: 8, D: 200 * time.Millisecond, Headers: http.Header{}, Timeout: time.Second})
	if peak.Load() > 2 || r.Status["200"] == 0 {
		t.Fatalf("peak %d, result %+v", peak.Load(), r)
	}
	leg := httptest.NewServer(inner)
	defer leg.Close()
	r = runLoad(context.Background(), loadConfig{Target: useTestServer(t, leg.URL), Path: "api-x", Method: "GET", C: 8, D: 300 * time.Millisecond, Headers: http.Header{}, Timeout: time.Second})
	// 2 workers x 20 ms: about 100 requests per second at most
	if got := r.OKPerSecond; got == 0 || got > 130 {
		t.Fatalf("legacy throughput %v req/s, want at most ~100", got)
	}
}

func TestAuthzStubReturnsTheDeviceKey(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/check/api/x", nil)
	req.Header.Set("x-lab-device", "d7")
	authz(rec, req)
	if rec.Code != 200 || rec.Header().Get("possessio-device") != "device:d7" {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	rec = httptest.NewRecorder()
	authz(rec, httptest.NewRequest("GET", "/check/api/x", nil))
	if rec.Header().Get("possessio-device") != "" {
		t.Fatal("no device, no key")
	}
}

func TestLoadCountsMissingRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-forwarded-for") == "10.200.0.1" {
			w.Header().Set("retry-after", "1")
		}
		w.WriteHeader(429)
	}))
	defer srv.Close()
	r := runLoad(context.Background(), loadConfig{Target: useTestServer(t, srv.URL), Path: "api-x", Method: "GET", C: 2, D: 100 * time.Millisecond, XFFPool: 2,
		Headers: http.Header{}, Timeout: time.Second})
	if r.Status["429"] == 0 || r.MissingRetry == 0 || r.MissingRetry >= r.Status["429"] {
		t.Fatalf("%+v", r)
	}
}

// An open loop spreads the workers over the interval instead of firing them together.
func TestOpenLoopIsSpread(t *testing.T) {
	var mu sync.Mutex
	var at []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
	}))
	defer srv.Close()
	runLoad(context.Background(), loadConfig{Target: useTestServer(t, srv.URL), Path: "api-x", Method: "GET", C: 10, Rate: 20, D: 450 * time.Millisecond,
		Headers: http.Header{}, Timeout: time.Second})
	mu.Lock()
	defer mu.Unlock()
	if len(at) < 5 {
		t.Fatalf("only %d requests", len(at))
	}
	first := at[0]
	early := 0
	for _, a := range at {
		if a.Sub(first) < 100*time.Millisecond {
			early++
		}
	}
	if early > 4 { // 20 req/s: about 2 in the first 100 ms, never all 10 workers at once
		t.Fatalf("%d of %d requests in the first 100 ms", early, len(at))
	}
}

func TestLimitListenerHoldsTheExtraConnection(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := limitListener(inner, 1)
	defer func() { _ = l.Close() }()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	a, _ := net.Dial("tcp", inner.Addr().String())
	defer func() {
		if a != nil {
			_ = a.Close()
		}
	}()
	first := <-accepted
	b, _ := net.Dial("tcp", inner.Addr().String())
	defer func() {
		if b != nil {
			_ = b.Close()
		}
	}()
	select {
	case <-accepted:
		t.Fatal("second connection accepted while the first is open")
	case <-time.After(100 * time.Millisecond):
	}
	_ = first.Close()
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(time.Second):
		t.Fatal("second connection never accepted after the first closed")
	}
}

func TestReportOneRowPerAttackAndMode(t *testing.T) {
	in := `{"name":"direct/flood-one/legit","seconds":10,"sent":200,"status":{"200":100},"ok_per_second":10,"ok_latency_ms":{"p50":5,"p95":9,"p99":12}}
{"name":"direct/flood-one/attack","seconds":10,"sent":9,"status":{"200":5,"503":4}}
{"name":"direct/flood-one/usage","usage":{"pb-lab-l7-legacy":{"cpu_pct":50.1,"mem":"7MiB"}}}
{"name":"normal/slowloris/attack","conns":3,"closed_by_server":3}
`
	var b strings.Builder
	if err := report(strings.NewReader(in), &b); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{"| flood-one | direct | 10.0 | 5 / 9 / 12 | 50 % | 200: 5, 503: 4 | 50 / - / - / - |",
		"| slowloris | normal | - | - | - | closed by server: 3, still open: 0, refused: 0 |"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

// O gerador de carga só mira os alvos e caminhos fixos do laboratório, escolhidos por nome.
func TestLoadTakesOnlyFixedTargetsAndPaths(t *testing.T) {
	c, err := parseLoad([]string{"-target", "envoy", "-path-name", "api-x", "-d", "1s"})
	if err != nil || c.Target != "envoy:8080" || labPath(c.Path) != "/api/x" {
		t.Fatalf("envoy api-x: %+v %v", c, err)
	}
	for _, n := range labPathNames() {
		if c, err := parseLoad([]string{"-target", "legacy", "-path-name", n, "-d", "1s"}); err != nil || c.Target != "legacy:8081" || labPath(c.Path) == "" {
			t.Errorf("legacy %s: %+v %v", n, c, err)
		}
	}
	_, err = parseLoad([]string{"-target", "example.com", "-d", "1s"})
	if err == nil || !strings.Contains(err.Error(), "envoy, legacy") {
		t.Fatalf("unknown target: %v", err)
	}
	_, err = parseLoad([]string{"-target", "envoy", "-path-name", "/etc/passwd", "-d", "1s"})
	if err == nil || !strings.Contains(err.Error(), "api-legit, api-x, auth-login, slow, wp-admin") {
		t.Fatalf("unknown path: %v", err)
	}
	if _, err := parseLoad([]string{"-target", "envoy", "-method", "CONNECT", "-d", "1s"}); err == nil || !strings.Contains(err.Error(), "TRACE") {
		t.Fatalf("unknown method: %v", err)
	}
	for _, args := range [][]string{{"-url", "http://8.8.8.8/"}, {"-target", "envoy", "-path", "/api/x"}} {
		if _, err := parseLoad(append(args, "-d", "1s")); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

// useTestServer aponta o gerador para o servidor httptest local (fora dos alvos fixos) só durante o teste.
func useTestServer(t *testing.T, u string) string {
	t.Helper()
	testBase = u + "/"
	t.Cleanup(func() { testBase = "" })
	return "test"
}
