// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"errors"
	"mime"
	"net/url"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Limits of the report endpoint (BK-CP21).
const (
	MaxReportBytes   = 16 << 10
	MaxReportsPerPOS = 20
	maxField         = 512
)

// Violation is a browser report after minimization (BK-CP22): no query string, no fragment, no sample of the
// script, no referrer, no copy of the policy, no user agent. A foreign URL keeps only its origin; a same-origin URL
// keeps its path. A report is a signal that anyone can forge, never an authorization (BK-CP23).
type Violation struct {
	Document    string `json:"document"`
	Directive   string `json:"directive"`
	Blocked     string `json:"blocked"`
	Source      string `json:"source,omitempty"`
	Line        int    `json:"line,omitempty"`
	Column      int    `json:"column,omitempty"`
	Disposition string `json:"disposition"`
	HadSample   bool   `json:"hadSample,omitempty"`
}

// ErrReport marks a report body the endpoint refuses (400).
var ErrReport = errors.New("csp: report refused")

// Members of the two report formats (CSP Level 3 and the Reporting API). A csp-violation report with any other
// member, or with a member repeated, is refused: the body comes from whoever can make a browser post to the
// endpoint, and is read only by the strict parser (jsonstrict), never by encoding/json (BK-CP21).
var (
	legacyTop    = set("csp-report")
	legacyBody   = set("document-uri", "referrer", "violated-directive", "effective-directive", "original-policy", "disposition", "blocked-uri", "line-number", "column-number", "source-file", "status-code", "script-sample")
	apiTop       = set("age", "body", "type", "url", "user_agent")
	apiViolation = set("documentURL", "referrer", "blockedURL", "effectiveDirective", "originalPolicy", "sourceFile", "sample", "disposition", "statusCode", "lineNumber", "columnNumber")
)

func set(ks ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range ks {
		m[k] = true
	}
	return m
}

// only reports whether every member of m is allowed.
func only(m map[string]any, allowed map[string]bool) bool {
	for k := range m {
		if !allowed[k] {
			return false
		}
	}
	return true
}

// fields reads string and integer members; a member of the wrong type refuses the report.
type fields struct {
	m  map[string]any
	ok bool
}

func (f *fields) str(k string) string {
	v, has := f.m[k]
	if !has || v == nil {
		return ""
	}
	s, isStr := v.(string)
	if !isStr {
		f.ok = false
	}
	return s
}

func (f *fields) num(k string) int {
	v, has := f.m[k]
	if !has || v == nil {
		return 0
	}
	n, isInt := v.(int64)
	if !isInt || n < 0 || n > 1<<31 {
		f.ok = false
		return 0
	}
	return int(n)
}

// ParseReports reads a report-uri body (application/csp-report) or a Reporting API body
// (application/reports+json) and returns the minimized violations. Other report types in a Reporting API batch are
// ignored. The size is checked before any parsing; duplicate or unknown members are refused.
func ParseReports(contentType string, body []byte) ([]Violation, error) {
	if len(body) == 0 || len(body) > MaxReportBytes {
		return nil, ErrReport
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, ErrReport
	}
	var out []Violation
	switch mt {
	case "application/csp-report", "application/json":
		top, err := jsonstrict.ParseObject(string(body))
		if err != nil || !only(top, legacyTop) {
			return nil, ErrReport
		}
		b, isObj := top["csp-report"].(map[string]any)
		if !isObj || !only(b, legacyBody) {
			return nil, ErrReport
		}
		f := fields{m: b, ok: true}
		dir := f.str("effective-directive")
		if dir == "" {
			// violated-directive vazio ou só espaços não tem primeira palavra: dir fica vazio e minimize recusa
			if w := strings.Fields(f.str("violated-directive")); len(w) > 0 {
				dir = w[0]
			}
		}
		v, ok := minimize(f.str("document-uri"), dir, f.str("blocked-uri"), f.str("source-file"), f.str("disposition"),
			f.num("line-number"), f.num("column-number"), f.str("script-sample") != "")
		_ = f.str("referrer") // type-checked, never kept
		_ = f.str("original-policy")
		_ = f.num("status-code")
		if !ok || !f.ok {
			return nil, ErrReport
		}
		out = append(out, v)
	case "application/reports+json":
		// The batch is an array; jsonstrict reads objects, so it is read as the only member of a wrapper.
		wrap, err := jsonstrict.ParseObject(`{"r":` + string(body) + `}`)
		if err != nil {
			return nil, ErrReport
		}
		rs, isList := wrap["r"].([]any)
		if !isList || len(wrap) != 1 || len(rs) > MaxReportsPerPOS {
			return nil, ErrReport
		}
		for _, x := range rs {
			r, isObj := x.(map[string]any)
			if !isObj || !only(r, apiTop) {
				return nil, ErrReport
			}
			if t, _ := r["type"].(string); t != "csp-violation" {
				continue
			}
			b, isObj := r["body"].(map[string]any)
			if !isObj || !only(b, apiViolation) {
				return nil, ErrReport
			}
			f := fields{m: b, ok: true}
			v, ok := minimize(f.str("documentURL"), f.str("effectiveDirective"), f.str("blockedURL"), f.str("sourceFile"),
				f.str("disposition"), f.num("lineNumber"), f.num("columnNumber"), f.str("sample") != "")
			_ = f.str("referrer") // type-checked, never kept
			_ = f.str("originalPolicy")
			_ = f.num("statusCode")
			if !f.ok {
				return nil, ErrReport
			}
			if ok {
				out = append(out, v)
			}
		}
	default:
		return nil, ErrReport
	}
	return out, nil
}

func clip(s string) string {
	if len(s) > maxField {
		return s[:maxField]
	}
	return s
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, clip(s))
}

func minimize(doc, dir, blocked, source, disp string, line, col int, sample bool) (Violation, bool) {
	du, err := url.Parse(clip(doc))
	if err != nil || du.Path == "" && du.Host == "" {
		return Violation{}, false
	}
	dir = strings.ToLower(clean(dir))
	if !directives[dir] {
		return Violation{}, false
	}
	if disp != "enforce" && disp != "report" {
		disp = "report"
	}
	if line < 0 || line > 1<<24 {
		line = 0
	}
	if col < 0 || col > 1<<24 {
		col = 0
	}
	path := RedactPath(du.EscapedPath())
	if path == "" {
		path = "/"
	}
	return Violation{
		Document:    clean(path),
		Directive:   dir,
		Blocked:     where(blocked, du.Host),
		Source:      sourceOf(source, du.Host),
		Line:        line,
		Column:      col,
		Disposition: disp,
		HadSample:   sample,
	}, true
}

// TokenSegment replaces a path segment that looks like a secret or an identifier in a kept path.
const TokenSegment = ":token"

// RedactPath is a same-origin path as it is kept in the log (BK-CP22): cut at the first ';' (path parameters such
// as jsessionid), and each segment that looks like a token (24 characters or more, or 16 or more that are hex, or
// base64 with digits) replaced by ":token". Session ids, reset links and object ids in the path never reach the log.
func RedactPath(p string) string {
	p, _, _ = strings.Cut(p, ";")
	seg := strings.Split(p, "/")
	for i, s := range seg {
		if tokenLike(s) {
			seg[i] = TokenSegment
		}
	}
	return strings.Join(seg, "/")
}

func tokenLike(s string) bool {
	if len(s) >= 24 {
		return true
	}
	if len(s) < 16 {
		return false
	}
	hex, b64, digits := true, true, 0
	for _, c := range s {
		isDigit := c >= '0' && c <= '9'
		isHex := isDigit || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '-'
		isB64 := isDigit || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_' || c == '+' || c == '=' || c == '%'
		if isDigit {
			digits++
		}
		hex = hex && isHex
		b64 = b64 && isB64
	}
	return hex && digits > 0 || b64 && digits >= 2
}

// where reduces a blocked URL: keywords as they are, data:/blob: as the scheme, same-origin URLs as their path,
// foreign URLs as their origin.
func where(blocked, docHost string) string {
	b := clean(blocked)
	switch strings.ToLower(b) {
	case "inline", "eval", "wasm-eval", "trusted-types-policy", "trusted-types-sink", "self", "":
		if b == "" {
			return "inline"
		}
		return strings.ToLower(b)
	}
	u, err := url.Parse(b)
	if err != nil || u.Scheme == "" {
		return "invalid"
	}
	switch strings.ToLower(u.Scheme) {
	case "data", "blob", "filesystem", "mediastream":
		return strings.ToLower(u.Scheme) + ":"
	}
	if u.Host == "" {
		return strings.ToLower(u.Scheme) + ":"
	}
	if strings.EqualFold(u.Host, docHost) {
		p := RedactPath(u.EscapedPath())
		if p == "" {
			p = "/"
		}
		return p
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func sourceOf(source, docHost string) string {
	if source == "" {
		return ""
	}
	w := where(source, docHost)
	if w == "inline" || w == "invalid" {
		return ""
	}
	return w
}

// Limiter caps reports per client address and in total (BK-CP21): a token bucket per address, one for all, and a
// bounded table that is cleared when full (the global bucket still holds then).
type Limiter struct {
	mu      sync.Mutex
	per     map[string]*bucket
	all     bucket
	perCap  float64
	perRate float64
	allCap  float64
	allRate float64
	maxKeys int
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewLimiter returns a limiter: perCap reports in a burst per address refilled at perRate per second; allCap and allRate for all.
func NewLimiter(perCap, perRate, allCap, allRate float64, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{per: map[string]*bucket{}, perCap: perCap, perRate: perRate, allCap: allCap, allRate: allRate,
		maxKeys: 10000, now: now}
}

func (b *bucket) take(capacity, rate float64, now time.Time) bool {
	if b.last.IsZero() {
		b.tokens, b.last = capacity, now
	}
	b.tokens += now.Sub(b.last).Seconds() * rate
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Allow spends one token of the address and one of the total.
func (l *Limiter) Allow(addr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.per[addr]
	if b == nil {
		if len(l.per) >= l.maxKeys {
			l.per = map[string]*bucket{}
		}
		b = &bucket{}
		l.per[addr] = b
	}
	if !b.take(l.perCap, l.perRate, now) {
		return false
	}
	return l.all.take(l.allCap, l.allRate, now)
}

// Dedup keeps one line per distinct violation (BK-CP24): the first occurrence is written, repeats are counted and
// written as one summary per Flush. The table is bounded; past the bound, new keys are only counted as overflow.
type Dedup struct {
	mu       sync.Mutex
	seen     map[string]int
	max      int
	overflow int
}

func NewDedup(max int) *Dedup { return &Dedup{seen: map[string]int{}, max: max} }

// Key is the identity of a violation for deduplication.
func Key(app, route string, v Violation) string {
	return strings.Join([]string{app, route, v.Document, v.Directive, v.Blocked, v.Source, v.Disposition}, "\x00")
}

// First reports whether the key is new; a repeat is counted.
func (d *Dedup) First(key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n, ok := d.seen[key]; ok {
		d.seen[key] = n + 1
		return false
	}
	if len(d.seen) >= d.max {
		d.overflow++
		return false
	}
	d.seen[key] = 0
	return true
}

// Flush returns the repeat counts since the last flush (keys with zero repeats are left out) and the overflow, and
// starts a new window: every key becomes new again.
func (d *Dedup) Flush() (map[string]int, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rep := map[string]int{}
	for k, n := range d.seen {
		if n > 0 {
			rep[k] = n
		}
	}
	o := d.overflow
	d.seen, d.overflow = map[string]int{}, 0
	return rep, o
}
