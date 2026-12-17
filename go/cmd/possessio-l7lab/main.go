// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-l7lab is the load lab of S-0029: a deliberately slow legacy backend, an ext_authz stub that plays
// the gate's validated device key, a load generator and a slow-client (slowloris) probe. Lab only: no keys, no
// proofs, no security decision. Standard library only.
//
//	possessio-l7lab legacy    -listen :8081 -pool 8 -work 20ms           # small worker pool; /slow costs 10x
//	possessio-l7lab authz     -listen :9191                              # 200 + possessio-device from x-lab-device
//	possessio-l7lab load      -target envoy|legacy -path-name api-x -c 50 -d 30s [-rate N] [-xff-pool N] [-device-pool N] [-H k:v] [-name S]
//	possessio-l7lab slowloris -addr host:port -conns 200 -d 20s
//
// load and slowloris print one JSON line with the results.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json" // only for the lab's own result lines; never security input
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "legacy":
		fs := flag.NewFlagSet("legacy", flag.ExitOnError)
		listen := fs.String("listen", ":8081", "address")
		pool := fs.Int("pool", 8, "requests served at once; the rest wait, as in a small thread pool")
		work := fs.Duration("work", 20*time.Millisecond, "work per request while holding a worker (busy CPU)")
		slow := fs.Duration("slow", 0, "/slow holds a worker this long without CPU, like a slow database (0: 10 x work of CPU)")
		maxConns := fs.Int("max-conns", 0, "open connections at most, like a prefork server's worker limit (0: no limit)")
		_ = fs.Parse(args)
		lis, err := net.Listen("tcp", *listen)
		if err != nil {
			fail(err)
		}
		if *maxConns > 0 {
			lis = limitListener(lis, *maxConns)
		}
		srv := &http.Server{Handler: newLegacy(*pool, *work, *slow), ReadHeaderTimeout: 60 * time.Second}
		fail(srv.Serve(lis))
	case "authz":
		fs := flag.NewFlagSet("authz", flag.ExitOnError)
		listen := fs.String("listen", ":9191", "address")
		_ = fs.Parse(args)
		srv := &http.Server{Addr: *listen, Handler: http.HandlerFunc(authz), ReadHeaderTimeout: 5 * time.Second}
		fail(srv.ListenAndServe())
	case "load":
		cfg, err := parseLoad(args)
		if err != nil {
			fail(err)
		}
		out(runLoad(context.Background(), cfg))
	case "report":
		if err := report(os.Stdin, os.Stdout); err != nil {
			fail(err)
		}
	case "slowloris":
		fs := flag.NewFlagSet("slowloris", flag.ExitOnError)
		addr := fs.String("addr", "envoy:8080", "host:port")
		conns := fs.Int("conns", 200, "connections")
		d := fs.Duration("d", 20*time.Second, "duration")
		_ = fs.Parse(args)
		out(slowloris(*addr, *conns, *d))
	default:
		usage()
	}
}

// legacy holds at most pool requests at once and burns work of CPU for each; /slow burns ten times as much, or waits
// slow without CPU when slow is set.
func newLegacy(pool int, work, slow time.Duration) http.Handler {
	slots := make(chan struct{}, pool)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // a caller that gave up does not keep its place in the queue
		case slots <- struct{}{}:
		case <-r.Context().Done():
			return
		}
		defer func() { <-slots }()
		cost := work
		if strings.HasPrefix(r.URL.Path, "/slow") {
			if slow > 0 {
				time.Sleep(slow)
				cost = 0
			} else {
				cost = 10 * work
			}
		}
		burn(cost)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("content-type", "text/plain")
		_, _ = io.WriteString(w, "ok\n") // sem ecoar o caminho do pedido (gosec G705)
	})
}

// limitListener accepts at most n connections at once; the next one waits in the kernel backlog, as with a prefork
// server whose workers are all busy.
func limitListener(l net.Listener, n int) net.Listener {
	return &limited{Listener: l, sem: make(chan struct{}, n)}
}

type limited struct {
	net.Listener
	sem chan struct{}
}

func (l *limited) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func burn(d time.Duration) {
	end := time.Now().Add(d)
	x := uint64(1)
	for time.Now().Before(end) {
		for i := 0; i < 1000; i++ {
			x = x*6364136223846793005 + 1442695040888963407
		}
	}
	_ = x
}

// authz plays the gate: it allows and returns the device key the gate would have validated (lab header x-lab-device).
func authz(w http.ResponseWriter, r *http.Request) {
	if d := r.Header.Get("x-lab-device"); d != "" {
		w.Header().Set("possessio-device", "device:"+d)
	}
	w.WriteHeader(http.StatusOK)
}

type loadConfig struct {
	Name       string
	Target     string // host:port of a fixed lab target (labTargets), never free text
	Path       string // name of a fixed lab path (labPaths), never free text
	Method     string
	C          int
	D          time.Duration
	Rate       int
	XFFPool    int
	XFF        string
	DevicePool int
	BodySize   int
	Costly     int
	Headers    http.Header
	Timeout    time.Duration
}

type headerFlags []string

func (h *headerFlags) String() string     { return strings.Join(*h, ",") }
func (h *headerFlags) Set(v string) error { *h = append(*h, v); return nil }

func parseLoad(args []string) (loadConfig, error) {
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	c := loadConfig{Headers: http.Header{}}
	var hs headerFlags
	fs.StringVar(&c.Name, "name", "load", "scenario name in the result line")
	var target string
	fs.StringVar(&target, "target", "", "lab target: "+strings.Join(labTargetNames(), " or "))
	fs.StringVar(&c.Path, "path-name", "api-x", "lab path: "+strings.Join(labPathNames(), ", "))
	fs.StringVar(&c.Method, "method", "GET", "method: "+strings.Join(labMethodNames, ", "))
	fs.IntVar(&c.C, "c", 50, "concurrent workers")
	fs.DurationVar(&c.D, "d", 30*time.Second, "duration")
	fs.IntVar(&c.Rate, "rate", 0, "total requests per second (0: as fast as the workers go)")
	fs.IntVar(&c.XFFPool, "xff-pool", 0, "x-forwarded-for from N distinct addresses (lab edge trusts one hop)")
	fs.StringVar(&c.XFF, "xff", "", "fixed x-forwarded-for")
	fs.IntVar(&c.DevicePool, "device-pool", 0, "x-lab-device from N distinct devices")
	fs.IntVar(&c.BodySize, "body", 0, "request body bytes")
	fs.IntVar(&c.Costly, "costly", 0, "POST a body of up to this many bytes that costs the gate's token search the most (0: off)")
	fs.DurationVar(&c.Timeout, "timeout", 10*time.Second, "per-request timeout")
	fs.Var(&hs, "H", "header k:v (repeatable)")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if target == "" || c.C < 1 || c.D <= 0 {
		return c, fmt.Errorf("load needs -target, -c >= 1 and -d > 0")
	}
	hostport, ok := labTargets[target]
	if !ok {
		return c, fmt.Errorf("-target %q: unknown; valid: %s", target, strings.Join(labTargetNames(), ", "))
	}
	if labMethod(c.Method) == "" {
		return c, fmt.Errorf("-method %q: unknown; valid: %s", c.Method, strings.Join(labMethodNames, ", "))
	}
	if labPath(c.Path) == "" {
		return c, fmt.Errorf("-path-name %q: unknown; valid: %s", c.Path, strings.Join(labPathNames(), ", "))
	}
	c.Target = hostport
	if c.Costly > 0 {
		c.Method = "POST"
	}
	for _, h := range hs {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return c, fmt.Errorf("header %q: want k:v", h)
		}
		c.Headers.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	return c, nil
}

// labTargets are the only destinations of the load generator: the services of the lab compose (deploy/lab/l7), the
// Possessio Envoy and the legacy app reached directly. The flag picks a name; there is no free URL.
var labTargets = map[string]string{
	"envoy":  "envoy:8080",
	"limits": "envoy-limits:8080", // the same proxy without the WAF, the gate and the per-device bucket
	"legacy": "legacy:8081",
}

// labBase is the request URL of a fixed target, a string constant chosen by a switch (no data from the flag).
func labBase(hostport string) string {
	switch hostport {
	case "envoy:8080":
		return "http://envoy:8080/"
	case "envoy-limits:8080":
		return "http://envoy-limits:8080/"
	case "legacy:8081":
		return "http://legacy:8081/"
	}
	return testBase // vazio fora dos testes: NewRequest falha e o pedido não sai
}

// testBase é o servidor httptest local dos testes; fora deles fica vazio.
var testBase string

func labTargetNames() []string {
	names := make([]string, 0, len(labTargets))
	for n := range labTargets {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// labPath is the request path of a fixed lab path name, a string constant chosen by a switch (no data from the
// flag); "" when the name is unknown. These are the paths the lab scripts use (deploy/lab/l7).
func labPath(name string) string {
	switch name {
	case "api-x":
		return "/api/x"
	case "api-legit":
		return "/api/legit"
	case "auth-login":
		return "/auth/login"
	case "wp-admin":
		return "/wp-admin"
	case "slow":
		return "/slow"
	}
	return ""
}

// labMethod is the request method, an http.Method constant chosen by a switch; "" when unknown. TRACE is there for
// the cheap 405 refusal of the lab (S-0029).
func labMethod(m string) string {
	switch m {
	case "GET":
		return http.MethodGet
	case "HEAD":
		return http.MethodHead
	case "POST":
		return http.MethodPost
	case "PUT":
		return http.MethodPut
	case "TRACE":
		return http.MethodTrace
	}
	return ""
}

var labMethodNames = []string{"GET", "HEAD", "POST", "PUT", "TRACE"}

func labPathNames() []string { return []string{"api-legit", "api-x", "auth-login", "slow", "wp-admin"} }

// poolAddr is the i-th lab source address (10.200.x.y), stable across runs.
func poolAddr(i int) string {
	return fmt.Sprintf("10.200.%d.%d", (i/250)%250, i%250+1)
}

// Result is one load scenario.
type Result struct {
	Name            string             `json:"name"`
	Seconds         float64            `json:"seconds"`
	Sent            int64              `json:"sent"`
	Status          map[string]int     `json:"status"`
	Errors          int64              `json:"errors"`
	OKPerSecond     float64            `json:"ok_per_second"`
	MissingRetry    int                `json:"missing_retry_after"`
	LatencyMs       map[string]float64 `json:"ok_latency_ms"`
	AllLatencyP99Ms float64            `json:"all_latency_p99_ms"`
}

func runLoad(ctx context.Context, c loadConfig) Result {
	tr := &http.Transport{MaxIdleConnsPerHost: c.C, MaxConnsPerHost: c.C, DisableCompression: true,
		IdleConnTimeout: 30 * time.Second}
	cl := &http.Client{Transport: tr, Timeout: c.Timeout}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, c.D)
	defer cancel()
	var (
		mu       sync.Mutex
		status   = map[string]int{}
		okLat    []float64
		allLat   []float64
		missing  int
		sent     atomic.Int64
		errs     atomic.Int64
		wg       sync.WaitGroup
		interval time.Duration
	)
	if c.Rate > 0 {
		interval = time.Duration(float64(time.Second) * float64(c.C) / float64(c.Rate))
	}
	body := strings.Repeat("a", c.BodySize)
	if c.Costly > 0 {
		body = costlyBody(c.Costly)
	}
	start := time.Now()
	for w := 0; w < c.C; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			n := 0
			// spread the workers over one interval, or they all fire together at every tick
			next := time.Now().Add(time.Duration(int64(interval) * int64(w) / int64(c.C)))
			for ctx.Err() == nil {
				if interval > 0 {
					if d := time.Until(next); d > 0 {
						select {
						case <-ctx.Done():
							return
						case <-time.After(d):
						}
					}
					next = next.Add(interval)
				}
				i := w + n*c.C
				n++
				var rb io.Reader
				if body != "" {
					rb = strings.NewReader(body)
				}
				// método, destino e caminho vêm de listas fixas (labMethod, labBase, labPath), nunca da flag
				req, err := http.NewRequestWithContext(ctx, labMethod(c.Method), labBase(c.Target), rb)
				if err != nil {
					errs.Add(1)
					return
				}
				req.URL.Path = labPath(c.Path)
				if c.Costly > 0 {
					req.Header.Set("content-type", "application/json")
				}
				for k, v := range c.Headers {
					req.Header[k] = v
				}
				switch {
				case c.XFF != "":
					req.Header.Set("x-forwarded-for", c.XFF)
				case c.XFFPool > 0:
					req.Header.Set("x-forwarded-for", poolAddr(i%c.XFFPool))
				}
				if c.DevicePool > 0 {
					req.Header.Set("x-lab-device", fmt.Sprintf("d%d", i%c.DevicePool))
				}
				t0 := time.Now()
				sent.Add(1)
				resp, err := cl.Do(req)
				lat := float64(time.Since(t0).Microseconds()) / 1000
				if err != nil {
					if ctx.Err() == nil {
						errs.Add(1)
					}
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				mu.Lock()
				status[fmt.Sprint(resp.StatusCode)]++
				allLat = append(allLat, lat)
				if resp.StatusCode < 300 {
					okLat = append(okLat, lat)
				}
				if (resp.StatusCode == 429 || resp.StatusCode == 503 || resp.StatusCode == 504) && resp.Header.Get("retry-after") == "" {
					missing++
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	r := Result{Name: c.Name, Seconds: round(secs), Sent: sent.Load(), Status: status, Errors: errs.Load(),
		OKPerSecond: round(float64(len(okLat)) / secs), MissingRetry: missing,
		LatencyMs:       map[string]float64{"p50": percentile(okLat, 50), "p95": percentile(okLat, 95), "p99": percentile(okLat, 99)},
		AllLatencyP99Ms: percentile(allLat, 99)}
	return r
}

// costlyBody is the body that costs the gate's token search the most, of the shapes tried: base64 of text with "+",
// "%2B" and "-" every 60 letters, so every layer has four readings and a UTF-7 start per piece.
func costlyBody(size int) string {
	text := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(`{"a":"v~>%2B+-_\u002b ey.x"}`, size/30)))
	var b strings.Builder
	for i := 0; i < len(text); i += 60 {
		b.WriteString(text[i:min(i+60, len(text))] + "+%2B-")
	}
	return `["` + b.String()[:max(0, min(b.Len(), size-4))] + `"]`
}

func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	i := int(p/100*float64(len(s))+0.5) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(s) {
		i = len(s) - 1
	}
	return round(s[i])
}

func round(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

// SlowResult counts how the server treated clients that never finish their headers.
type SlowResult struct {
	Name           string  `json:"name"`
	Conns          int     `json:"conns"`
	Refused        int     `json:"refused"`
	ClosedByServer int     `json:"closed_by_server"`
	StillOpen      int     `json:"still_open"`
	MedianCloseS   float64 `json:"median_close_seconds"`
}

func slowloris(addr string, conns int, d time.Duration) SlowResult {
	var (
		mu     sync.Mutex
		closed []float64
		r      = SlowResult{Name: "slowloris", Conns: conns}
		wg     sync.WaitGroup
	)
	deadline := time.Now().Add(d)
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				mu.Lock()
				r.Refused++
				mu.Unlock()
				return
			}
			defer func() { _ = c.Close() }()
			t0 := time.Now()
			_, _ = fmt.Fprintf(c, "GET /api/slow-%d HTTP/1.1\r\nHost: lab\r\n", i)
			gone := make(chan struct{})
			go func() { _, _ = io.Copy(io.Discard, bufio.NewReader(c)); close(gone) }()
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-gone:
					mu.Lock()
					r.ClosedByServer++
					closed = append(closed, time.Since(t0).Seconds())
					mu.Unlock()
					return
				case <-tick.C:
					if time.Now().After(deadline) {
						mu.Lock()
						r.StillOpen++
						mu.Unlock()
						return
					}
					if _, err := fmt.Fprintf(c, "x-slow-%d: a\r\n", time.Now().UnixNano()%1000); err != nil {
						mu.Lock()
						r.ClosedByServer++
						closed = append(closed, time.Since(t0).Seconds())
						mu.Unlock()
						return
					}
				}
			}
		}(i)
	}
	wg.Wait()
	r.MedianCloseS = percentile(closed, 50)
	return r
}

// report turns compare.sh result lines into a Markdown table: one row per attack and mode.
func report(r io.Reader, w io.Writer) error {
	type row struct {
		legit, attack map[string]any
		usage         map[string]any
	}
	rows := map[string]*row{}
	var order []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		name, _ := m["name"].(string)
		parts := strings.Split(name, "/")
		if len(parts) != 3 {
			continue
		}
		key := parts[1] + "|" + parts[0]
		if rows[key] == nil {
			rows[key] = &row{}
			order = append(order, key)
		}
		switch parts[2] {
		case "legit":
			rows[key].legit = m
		case "attack":
			rows[key].attack = m
		case "usage":
			rows[key].usage, _ = m["usage"].(map[string]any)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	num := func(m map[string]any, k string) float64 { f, _ := m[k].(float64); return f }
	cpu := func(u map[string]any, c string) string {
		if v, ok := u["pb-lab-l7-"+c].(map[string]any); ok {
			return fmt.Sprintf("%.0f", num(v, "cpu_pct"))
		}
		return "-"
	}
	if _, err := fmt.Fprintln(w, "| Attack | Mode | Legit ok/s (of 20) | Legit p50 / p95 / p99 ms | Legit failed | Attack answers | CPU % legacy / Envoy / WAF / gate |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "|---|---|---|---|---|---|---|"); err != nil {
		return err
	}
	for _, key := range order {
		rw := rows[key]
		attack, mode, _ := strings.Cut(key, "|")
		legit := "-"
		lat := "-"
		failed := "-"
		if rw.legit != nil {
			l, _ := rw.legit["ok_latency_ms"].(map[string]any)
			sent := num(rw.legit, "sent")
			ok := num(rw.legit, "ok_per_second") * num(rw.legit, "seconds")
			legit = fmt.Sprintf("%.1f", num(rw.legit, "ok_per_second"))
			lat = fmt.Sprintf("%.0f / %.0f / %.0f", num(l, "p50"), num(l, "p95"), num(l, "p99"))
			if sent > 0 {
				failed = fmt.Sprintf("%.0f %%", 100*(sent-ok)/sent)
			}
		}
		ans := "-"
		if rw.attack != nil {
			if st, ok := rw.attack["status"].(map[string]any); ok {
				var codes []string
				for c := range st {
					codes = append(codes, c)
				}
				sort.Strings(codes)
				var b []string
				for _, c := range codes {
					b = append(b, fmt.Sprintf("%s: %.0f", c, num(st, c)))
				}
				if e := num(rw.attack, "errors"); e > 0 {
					b = append(b, fmt.Sprintf("errors: %.0f", e))
				}
				ans = strings.Join(b, ", ")
			} else {
				ans = fmt.Sprintf("closed by server: %.0f, still open: %.0f, refused: %.0f", num(rw.attack, "closed_by_server"),
					num(rw.attack, "still_open"), num(rw.attack, "refused"))
			}
		}
		proxy := "envoy"
		if mode == "limits" {
			proxy = "envoy-limits"
		}
		if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s / %s / %s / %s |\n", attack, mode, legit, lat, failed, ans,
			cpu(rw.usage, "legacy"), cpu(rw.usage, proxy), cpu(rw.usage, "waf"), cpu(rw.usage, "gate")); err != nil {
			return err
		}
	}
	return nil
}

func out(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: possessio-l7lab legacy|authz|load|slowloris [flags]")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "possessio-l7lab:", err)
	os.Exit(1)
}
