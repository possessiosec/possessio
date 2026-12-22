// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rollout

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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
	// Connect dials this host:port instead of the URL's host; TLS name and
	// Host header stay the URL's. The probe then reaches the local edge
	// without depending on public DNS or on hairpin NAT (BK-OP57).
	Connect string `json:"connect,omitempty"`
	// CA is a PEM file read at every probe, so a renewed certificate needs no
	// restart. Empty: the prober's roots.
	CA string `json:"ca,omitempty"`
	// AcceptRefusal counts the gate's own refusal (401 or 403 with the gate's
	// JSON body, see gateRefusal) as healthy: a route in enforce refuses a
	// probe without proof, and that refusal says edge and gate are alive. A
	// bare 401/403, or one with the plain-text body of the WAF or of the edge,
	// is still down: it does not prove the gate answered (BK-OP57).
	AcceptRefusal bool `json:"accept_refusal,omitempty"`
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
	if t.Connect != "" {
		h, p, err := net.SplitHostPort(t.Connect)
		if n, perr := strconv.Atoi(p); err != nil || h == "" || perr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("rollout: connect inválido em %s (host:porta)", t.Name)
		}
	}
	if t.CA != "" && (!filepath.IsAbs(t.CA) || filepath.Clean(t.CA) != t.CA) {
		return fmt.Errorf("rollout: ca precisa ser um caminho absoluto limpo em %s", t.Name)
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

// Prober runs HTTP probes. A probe is healthy on 2xx or 3xx within Timeout,
// and on the gate's 401 or 403 when its target accepts a refusal.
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

// client is the shared client, or one of its own for a target with its own
// address or CA. Connections are never kept, so a client costs nothing more.
func (p *Prober) client(t Target) (*http.Client, error) {
	tr, ok := p.Client.Transport.(*http.Transport)
	if !ok || (t.Connect == "" && t.CA == "") {
		return p.Client, nil
	}
	tr = tr.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if t.CA != "" {
		pem, err := os.ReadFile(t.CA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("rollout: CA da sonda sem certificado PEM")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	if t.Connect != "" {
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, t.Connect)
		}
	}
	c := *p.Client
	c.Transport = tr
	return &c, nil
}

// gateRefusal tells the gate's refusal from any other 401 or 403. The gate
// always refuses with a JSON object whose "error" is a short code
// ({"error":"invalid_token"}, or the same inside application/problem+json);
// the WAF answers "request refused" in plain text, Envoy's RBAC "RBAC: access
// denied", and an empty or HTML body proves nothing. An application that
// itself answers 401 with that JSON is up anyway: something past the gate
// replied.
func gateRefusal(status int, body []byte) bool {
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return false
	}
	var v struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &v) != nil {
		return false
	}
	return gateErrorRe.MatchString(v.Error)
}

var gateErrorRe = regexp.MustCompile(`^[a-z][a-z_]{2,63}$`)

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
	client, err := p.client(t)
	if err != nil {
		return Sample{At: start, OK: false}
	}
	resp, err := client.Do(req)
	lat := now().Sub(start)
	if err != nil {
		return Sample{At: start, OK: false, Latency: lat}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	ok := resp.StatusCode >= 200 && resp.StatusCode < 400 ||
		t.AcceptRefusal && gateRefusal(resp.StatusCode, body)
	out := Sample{At: start, OK: ok, Latency: lat}
	if d, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		// Date has one-second resolution: the skew is good to about a second.
		out.Skew, out.HasSkew = start.Add(lat/2).Sub(d), true
	}
	return out
}
