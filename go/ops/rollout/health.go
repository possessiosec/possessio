// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rollout

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"sync"
	"time"
)

// Target roles: what breaks when a probe of that role fails.
const (
	RoleApp  = "app"  // a protected application, reached through the gate
	RoleGate = "gate" // the gate's own health endpoint
	RoleEdge = "edge" // the edge (Envoy/WAF) health endpoint
)

// Sides: the version in service and the canary.
const (
	SideStable = "stable"
	SideCanary = "canary"
)

// Target is one health probe.
type Target struct {
	Name string `json:"name"`
	Role string `json:"role"`
	Side string `json:"side"`
	URL  string `json:"url"`
	// Service is the compose service behind a gate or edge probe, restarted
	// when it hangs (BK-LG40). Empty: never restarted (always for "app").
	Service string `json:"service,omitempty"`
}

// Validate refuses targets that are not plain https/http health URLs.
func (t Target) Validate() error {
	switch t.Role {
	case RoleApp, RoleGate, RoleEdge:
	default:
		return fmt.Errorf("rollout: papel %q inválido", t.Role)
	}
	switch t.Side {
	case SideStable, SideCanary:
	default:
		return fmt.Errorf("rollout: lado %q inválido", t.Side)
	}
	if t.Service != "" && (t.Role == RoleApp || !serviceRe.MatchString(t.Service)) {
		return fmt.Errorf("rollout: serviço inválido em %s (aplicação protegida nunca é reiniciada)", t.Name)
	}
	u, err := url.Parse(t.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return fmt.Errorf("rollout: URL de sonda inválida em %s", t.Name)
	}
	return nil
}

var serviceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Sample is one probe result. Skew is this host's clock minus the server's
// Date header (corrected by half the latency); HasSkew says it was measured.
type Sample struct {
	At      time.Time
	OK      bool
	Latency time.Duration
	Skew    time.Duration
	HasSkew bool
}

// Stats summarise a window of samples of one target.
type Stats struct {
	Target         Target        `json:"target"`
	Samples        int           `json:"samples"`
	Errors         int           `json:"errors"`
	ErrorRate      float64       `json:"error_rate"`
	P50            time.Duration `json:"p50_ns"`
	P99            time.Duration `json:"p99_ns"`
	Last           time.Duration `json:"last_ns"`
	Skew           time.Duration `json:"skew_ns"`
	HasSkew        bool          `json:"has_skew"`
	ConsecutiveBad int           `json:"consecutive_bad"`
	LastAt         time.Time     `json:"last_at"`
}

// Window keeps the recent samples of every target.
type Window struct {
	mu   sync.Mutex
	span time.Duration
	max  int
	data map[string][]Sample
	tgts map[string]Target
}

// NewWindow keeps at most max samples per target, none older than span.
func NewWindow(span time.Duration, max int) *Window {
	return &Window{span: span, max: max, data: map[string][]Sample{}, tgts: map[string]Target{}}
}

// Add records a sample.
func (w *Window) Add(t Target, s Sample) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tgts[t.Name] = t
	l := append(w.data[t.Name], s)
	cut := 0
	for cut < len(l) && (len(l)-cut > w.max || s.At.Sub(l[cut].At) > w.span) {
		cut++
	}
	w.data[t.Name] = append([]Sample(nil), l[cut:]...)
}

// Reset forgets every sample of one side (used when a canary starts or ends).
func (w *Window) Reset(side string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for n, t := range w.tgts {
		if t.Side == side {
			delete(w.data, n)
		}
	}
}

// Stats returns the summary of each target, sorted by name.
func (w *Window) Stats() []Stats {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []Stats
	for n, l := range w.data {
		out = append(out, summarize(w.tgts[n], l))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target.Name < out[j].Target.Name })
	return out
}

func summarize(t Target, l []Sample) Stats {
	s := Stats{Target: t, Samples: len(l)}
	if len(l) == 0 {
		return s
	}
	var lat []time.Duration
	for _, x := range l {
		if !x.OK {
			s.Errors++
			continue
		}
		lat = append(lat, x.Latency)
	}
	for i := len(l) - 1; i >= 0 && !l[i].OK; i-- {
		s.ConsecutiveBad++
	}
	s.ErrorRate = float64(s.Errors) / float64(len(l))
	s.Last = l[len(l)-1].Latency
	s.LastAt = l[len(l)-1].At
	for i := len(l) - 1; i >= 0; i-- {
		if l[i].HasSkew {
			s.Skew, s.HasSkew = l[i].Skew, true
			break
		}
	}
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		s.P50 = lat[(len(lat)-1)*50/100]
		s.P99 = lat[(len(lat)-1)*99/100]
	}
	return s
}

// Prober runs HTTP probes. A probe is healthy on 2xx or 3xx within Timeout.
type Prober struct {
	Client  *http.Client
	Timeout time.Duration
	Now     func() time.Time
}

// NewProber builds a prober that trusts caFile (PEM) when given, else the
// system roots. It never follows redirects to another host.
func NewProber(caPEM []byte, timeout time.Duration) (*Prober, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("rollout: CA das sondas sem certificado PEM")
		}
		tc.RootCAs = pool
	}
	c := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Prober{Client: c, Timeout: timeout}, nil
}

// Probe measures one target once.
func (p *Prober) Probe(ctx context.Context, t Target) Sample {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	start := now()
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		return Sample{At: start, OK: false}
	}
	req.Header.Set("User-Agent", "possessio-ops-probe")
	resp, err := p.Client.Do(req)
	lat := now().Sub(start)
	if err != nil {
		return Sample{At: start, OK: false, Latency: lat}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	out := Sample{At: start, OK: resp.StatusCode >= 200 && resp.StatusCode < 400, Latency: lat}
	if d, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		// Date has one-second resolution: the skew is good to about a second.
		out.Skew, out.HasSkew = start.Add(lat/2).Sub(d), true
	}
	return out
}
