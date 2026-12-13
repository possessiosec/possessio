// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"mime"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Header names the engine sets on a diverted request (S-0027: the zone route matches the first one).
const (
	HeaderDivert = "possessio-deceive-divert"
	HeaderDecoy  = "possessio-deceive-decoy"
)

// Options are the engine's collaborators.
type Options struct {
	Marks Marks            // default: in-memory
	Log   func(string)     // one JSON event per line; default: discard
	Clock func() time.Time // default: time.Now
}

// Engine decides, per exchange, what to insert and what a returning decoy means.
type Engine struct {
	cfg   *Config
	keys  *Keyring
	gen   *Generator
	marks Marks
	log   func(string)
	clock func() time.Time
	mode  atomic.Value // Mode

	inserted, passthrough, trips, diverted atomic.Int64
}

// New builds the engine.
func New(cfg *Config, keys *Keyring, o Options) *Engine {
	if o.Clock == nil {
		o.Clock = time.Now
	}
	if o.Marks == nil {
		o.Marks = NewMemoryMarks(100_000, o.Clock)
	}
	if o.Log == nil {
		o.Log = func(string) {}
	}
	e := &Engine{cfg: cfg, keys: keys, marks: o.Marks, log: o.Log, clock: o.Clock}
	e.gen = &Generator{keys: keys, vocab: cfg.Vocabulary, prefix: cfg.DecoyPrefix, isReal: cfg.isReal,
		real: newFieldSet(cfg.RealFields, 4096)}
	e.mode.Store(cfg.Mode)
	return e
}

// Mode is the mode in force.
func (e *Engine) Mode() Mode { return e.mode.Load().(Mode) }

// SetMode changes the mode without a restart.
func (e *Engine) SetMode(m Mode) { e.mode.Store(m) }

// Stats are the counters since start.
type Stats struct{ Inserted, Passthrough, Trips, Diverted int64 }

// Stats returns the counters.
func (e *Engine) Stats() Stats {
	return Stats{e.inserted.Load(), e.passthrough.Load(), e.trips.Load(), e.diverted.Load()}
}

// Exchange is the engine's state for one request and its response.
type Exchange struct {
	method, path string
	route        *Route
	subject      string   // who the page is served to; empty = no insertion
	keys         []string // mark keys: session, certificate, device, address
	excepted     bool
	diverted     bool
	formBody     bool
	watch        bool
	enc          string
	headers      [][2]string
}

// Verdict is what the edge does with the request.
type Verdict struct {
	Divert        bool        // send to the deception zone: set these headers and pick the route again
	SetHeaders    [][2]string // with Divert
	WantBody      bool        // buffer the request body (URL-encoded form)
	WatchResponse bool        // send the response headers
	Body          []byte      // a replacement request body (decoy field removed), nil = unchanged
}

// Header helpers over lower-cased pairs.
func one(h [][2]string, name string) string {
	for _, kv := range h {
		if kv[0] == name {
			return kv[1]
		}
	}
	return ""
}

func all(h [][2]string, name string) []string {
	var out []string
	for _, kv := range h {
		if kv[0] == name {
			out = append(out, kv[1])
		}
	}
	return out
}

func cookieValue(values []string, name string) string {
	for _, v := range values {
		for _, part := range strings.Split(v, ";") {
			k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && k == name {
				return val
			}
		}
	}
	return ""
}

func hashKey(prefix, v string) string {
	s := sha256.Sum256([]byte(v))
	return prefix + base64.RawURLEncoding.EncodeToString(s[:18])
}

func (e *Engine) address(h [][2]string) netip.Addr {
	v := all(h, e.cfg.Subject.AddressHeader)
	if len(v) == 0 {
		return netip.Addr{}
	}
	parts := strings.Split(v[len(v)-1], ",")
	a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])) // the entry Envoy appended
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// Request reads the request headers (pseudo-headers included, names lower case).
func (e *Engine) Request(h [][2]string) (x *Exchange, v Verdict) {
	x = &Exchange{method: one(h, ":method")}
	defer func() {
		if recover() != nil { // the engine never fails a request
			x, v = &Exchange{}, Verdict{}
		}
	}()
	mode := e.Mode()
	if mode == ModeOff {
		return x, Verdict{}
	}
	rawPath := one(h, ":path")
	path, rawQuery, _ := strings.Cut(rawPath, "?")
	x.path = path
	x.route = e.cfg.route(path)
	s := e.cfg.Subject
	var cookie, cert, device string
	if s.Cookie != "" {
		cookie = cookieValue(all(h, "cookie"), s.Cookie)
	}
	if s.CertHeader != "" {
		cert = one(h, s.CertHeader)
	}
	if s.DeviceHeader != "" {
		device = one(h, s.DeviceHeader)
	}
	switch {
	case device != "":
		x.subject = "d:" + device
	case cert != "":
		x.subject = "c:" + cert
	case cookie != "":
		x.subject = "s:" + cookie
	}
	addr := e.address(h)
	for _, k := range [][2]string{{"s:", cookie}, {"c:", cert}, {"d:", device}} {
		if k[1] != "" {
			x.keys = append(x.keys, hashKey(k[0], k[1]))
		}
	}
	if addr.IsValid() && *e.cfg.MarkAddress {
		x.keys = append(x.keys, "a:"+addr.String())
	}
	now := e.clock()
	for i := range e.cfg.Exceptions {
		ex := &e.cfg.Exceptions[i]
		if ex.matches(addr, device, now) || ex.matches(addr, cert, now) {
			x.excepted = true
		}
	}
	// Tokens anywhere in the request line and headers (BK-Y20, BK-Y21, BK-Y23).
	scan := []string{path, rawQuery}
	for _, kv := range h {
		if !strings.HasPrefix(kv[0], ":") {
			scan = append(scan, kv[1])
		}
	}
	trips := e.findTokens(x, scan, "request")
	if len(trips) > 0 {
		e.trip(x, trips)
	} else if mode == ModeEnforce && !x.excepted && len(x.keys) > 0 && e.marks.Marked(x.keys) {
		x.diverted = true
		e.log(e.event("decoy.diverted", x, map[string]any{"reason": "marked"}))
	}
	if x.diverted {
		e.diverted.Add(1)
		return x, Verdict{Divert: true, SetHeaders: e.divertHeaders(x, trips)}
	}
	if x.subject == "" {
		return x, Verdict{}
	}
	ct, _, _ := mime.ParseMediaType(one(h, "content-type"))
	cl, _ := strconv.Atoi(one(h, "content-length"))
	if x.method == "POST" && ct == "application/x-www-form-urlencoded" && cl > 0 && cl <= e.cfg.MaxScan {
		x.formBody = true
		return x, Verdict{WantBody: true}
	}
	if (x.method == "GET" || x.method == "HEAD") && x.route != nil && !x.route.SharedCache && acceptsHTML(one(h, "accept")) {
		x.watch = true
		return x, Verdict{WatchResponse: true}
	}
	return x, Verdict{}
}

func acceptsHTML(a string) bool {
	if a == "" {
		return true
	}
	for _, part := range strings.Split(a, ",") {
		t, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		if t == "text/html" || t == "*/*" || t == "text/*" {
			return true
		}
	}
	return false
}

// RequestBody inspects a buffered URL-encoded form: tokens anywhere, the decoy field with a changed value
// (BK-Y22, BK-Y24), and removes every decoy field before the backend sees it (BK-Y17).
func (e *Engine) RequestBody(x *Exchange, body []byte) (v Verdict) {
	defer func() {
		if recover() != nil {
			v = Verdict{}
		}
	}()
	if x == nil || !x.formBody || e.Mode() == ModeOff {
		return Verdict{}
	}
	scan := body
	if len(scan) > e.cfg.MaxScan {
		scan = scan[:e.cfg.MaxScan]
	}
	trips := e.findTokens(x, []string{string(scan)}, "body")
	names := e.gen.FieldNames(x.subject, Day(e.clock()), e.cfg.FieldDays)
	var kept []string
	removed := false
	for _, pair := range strings.Split(string(body), "&") {
		k, val, _ := strings.Cut(pair, "=")
		name, err1 := url.QueryUnescape(k)
		value, err2 := url.QueryUnescape(val)
		if orig, ok := names[strings.ToLower(name)]; ok && err1 == nil && err2 == nil {
			removed = true
			if !contains(orig, value) {
				trips = append(trips, trip{kind: KindField, same: true, where: "body"})
			}
			continue
		}
		kept = append(kept, pair)
	}
	if len(trips) > 0 {
		e.trip(x, trips)
	}
	if removed {
		v.Body = []byte(strings.Join(kept, "&"))
	}
	if x.diverted {
		e.diverted.Add(1)
		v.Divert, v.SetHeaders = true, e.divertHeaders(x, trips)
	}
	return v
}

type trip struct {
	kind  Kind
	same  bool
	where string
	age   int
}

// findTokens finds decoy tokens in the given texts, case folded (BK-Y23: "anywhere in any request").
func (e *Engine) findTokens(x *Exchange, texts []string, where string) []trip {
	var out []trip
	seen := map[string]bool{}
	today := int(Day(e.clock()))
	budget := 32
	for _, t := range texts {
		t = strings.ToLower(t)
		for i := 0; i < len(t) && budget > 0; {
			if !alnum(t[i]) {
				i++
				continue
			}
			j := i
			for j < len(t) && alnum(t[j]) {
				j++
			}
			if j-i == TokenLen && !seen[t[i:j]] {
				seen[t[i:j]] = true
				budget--
				if tok, ok := e.keys.Verify(t[i:j]); ok {
					age := today - int(tok.Day)
					if age >= -1 && age <= e.cfg.TokenDays {
						out = append(out, trip{kind: tok.Kind, same: e.keys.SameSubject(tok, x.subject), where: where, age: age})
					}
				}
			}
			i = j
		}
	}
	return out
}

func alnum(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }

// trip logs every decoy touched and, in enforce mode and outside the exception list, marks the subject and
// diverts the request (BK-Y26, BK-Y27).
func (e *Engine) trip(x *Exchange, trips []trip) {
	mode := e.Mode()
	action := "observe"
	switch {
	case x.excepted:
		action = "exception"
	case mode == ModeEnforce:
		action = "divert"
		x.diverted = true
		if len(x.keys) > 0 {
			e.marks.Mark(x.keys, time.Duration(e.cfg.MarkMinutes)*time.Minute)
		}
	}
	for _, t := range trips {
		e.trips.Add(1)
		e.log(e.event("decoy.tripped", x, map[string]any{"kind": t.kind.String(), "same_subject": t.same,
			"where": t.where, "age_days": t.age, "action": action}))
	}
}

func (e *Engine) divertHeaders(x *Exchange, trips []trip) [][2]string {
	seed := x.subject
	if len(x.keys) > 0 {
		seed = x.keys[0]
	}
	id := e.keys.mac(0, []byte("divert"), []byte(seed))
	h := [][2]string{{HeaderDivert, base64.RawURLEncoding.EncodeToString(id[:18])}}
	if len(trips) > 0 {
		same := "0"
		if trips[0].same {
			same = "1"
		}
		h = append(h, [2]string{HeaderDecoy, trips[0].kind.String() + ";same=" + same})
	}
	return h
}

// event is one JSON log line. The subject goes out only as a keyed tag (BK-Y26: "subject in hash"), the path only
// as the route id.
func (e *Engine) event(name string, x *Exchange, attrs map[string]any) string {
	m := map[string]any{"event": name, "at": e.clock().UTC().Format(time.RFC3339), "mode": string(e.Mode())}
	if x != nil {
		if x.subject != "" {
			t := e.keys.SubjectTag(0, x.subject)
			m["subject"] = hex.EncodeToString(t[:])
		}
		if x.route != nil {
			m["route"] = x.route.ID
		}
		m["method"] = x.method
	}
	for k, v := range attrs {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}
