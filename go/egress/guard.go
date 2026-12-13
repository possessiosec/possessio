// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ContextVerifier verifies the possessio-context assertion (BK-QC11); *pcontext.Verifier satisfies it.
type ContextVerifier interface {
	Verify(headerValues []string, method, publicHTU string) (map[string]any, error)
}

// Identity is who the gate verified for the request.
type Identity struct {
	Subject string
	Device  string
	Source  string // "context" or "session"
}

// Request is what the request headers phase carries; header names in lowercase.
type Request struct {
	Headers [][2]string
}

func (r Request) all(name string) []string {
	var out []string
	for _, h := range r.Headers {
		if h[0] == name {
			out = append(out, h[1])
		}
	}
	return out
}

func (r Request) one(name string) string {
	if v := r.all(name); len(v) > 0 {
		return v[0]
	}
	return ""
}

// Verdict tells the ext_proc layer what to do with the phase.
type Verdict struct {
	Block               bool
	Status              int
	StripAcceptEncoding bool // covered route (BK-QC14)
	WantRequestBody     bool // login route (BK-QC13)
	WantResponseBody    bool // covered route (BK-QC13)
}

func pass() Verdict              { return Verdict{Status: 200} }
func block(status int) Verdict   { return Verdict{Block: true, Status: status} }
func (v Verdict) String() string { return fmt.Sprintf("Verdict[block=%v %d]", v.Block, v.Status) }

// Exchange is the state of one request and its response.
type Exchange struct {
	route       *Route
	id          *Identity
	holder      string   // first holder, for logs
	holders     []string // quarantine keys (BK-QC32)
	requestID   string
	login       bool
	user        string
	reqCookie   string
	contentType string
	blocked     bool
}

// Route is the covered route id, or "" when the path is not covered.
func (x *Exchange) Route() string {
	if x.route == nil {
		return ""
	}
	return x.route.ID
}

// Identity is the verified identity, or nil.
func (x *Exchange) Identity() *Identity { return x.id }

// Options are the guard's dependencies; zero values are safe defaults.
type Options struct {
	Context ContextVerifier // nil: only session bindings give identity
	Clock   func() time.Time
	Log     func(string)
	Key     []byte // HMAC key for logs and session keys; random when nil
}

// Guard is possessio-egress. Owners and modes can be swapped at run time.
type Guard struct {
	cfg        *Config
	owners     atomic.Pointer[Owners]
	modes      atomic.Pointer[Modes]
	ctx        ContextVerifier
	clock      func() time.Time
	log        func(string)
	key        []byte
	sessions   *table
	quarantine *table
}

// Table bounds (BK-QC12, BK-QC33).
const (
	MaxSessions = 100_000
	MaxHolders  = 100_000
)

// New builds the guard. cfg must come from ParseConfig.
func New(cfg *Config, owners *Owners, modes Modes, o Options) *Guard {
	g := &Guard{cfg: cfg, ctx: o.Context, clock: o.Clock, log: o.Log, key: o.Key,
		sessions: newTable(MaxSessions), quarantine: newTable(MaxHolders)}
	if g.clock == nil {
		g.clock = time.Now
	}
	if g.log == nil {
		g.log = func(s string) { log.Print(s) }
	}
	if g.key == nil {
		g.key = make([]byte, 32)
		if _, err := rand.Read(g.key); err != nil {
			panic(err)
		}
	}
	if owners == nil {
		owners = &Owners{byValue: map[string][]string{}}
	}
	g.owners.Store(owners)
	g.modes.Store(&modes)
	return g
}

// SwapOwners installs a new owners file; exchanges in flight finish with the old one only for canaries already read.
func (g *Guard) SwapOwners(o *Owners) { g.owners.Store(o) }

// SwapModes installs new modes.
func (g *Guard) SwapModes(m Modes) { g.modes.Store(&m) }

// Modes in force.
func (g *Guard) Modes() Modes { return *g.modes.Load() }

func (g *Guard) mac(s string) string {
	h := hmac.New(sha256.New, g.key)
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))[:24]
}

var safeTx = func(s string) string {
	if len(s) == 0 || len(s) > 128 {
		return "-"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(alnum(c) || c == '.' || c == '_' || c == ':' || c == '-') {
			return "-"
		}
	}
	return s
}

func (g *Guard) emit(x *Exchange, rel, outcome, owner string) {
	h, o := "-", "-"
	if x.holder != "" {
		h = g.mac(x.holder)
	}
	if owner != "" {
		o = g.mac(owner)
	}
	route := x.Route()
	if route == "" {
		route = "-"
	}
	g.log(fmt.Sprintf("possessio-egress relation=%s outcome=%s tx=%q route=%q holder=%q owner=%q",
		rel, outcome, safeTx(x.requestID), route, h, o))
}

func cookieValue(headers []string, name string) string {
	for _, line := range headers {
		for _, part := range strings.Split(line, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && k == name {
				return v
			}
		}
	}
	return ""
}

func pathOnly(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

// Request handles the request headers phase: identity, quarantine, route and what to ask Envoy for.
func (g *Guard) Request(r Request) (*Exchange, Verdict) {
	x := &Exchange{requestID: r.one("x-request-id")}
	method, rawPath := r.one(":method"), r.one(":path")
	if method == "" || rawPath == "" {
		g.emit(x, "-", "unreadable", "")
		return x, block(503) // BK-QC15
	}
	path := pathOnly(rawPath)
	now := g.clock()
	if g.ctx != nil && g.cfg.Context != nil {
		if vals := r.all("possessio-context"); len(vals) > 0 {
			origin := g.cfg.Context.Origin
			if origin == "" {
				scheme := r.one(":scheme")
				if scheme == "" {
					scheme = "https"
				}
				origin = scheme + "://" + r.one(":authority")
			}
			if claims, err := g.ctx.Verify(vals, method, origin+path); err == nil {
				if sub, _ := claims["sub"].(string); sub != "" {
					dev, _ := claims["device_id"].(string)
					x.id = &Identity{Subject: sub, Device: dev, Source: "context"}
				}
			}
		}
	}
	if s := g.cfg.Session; s != nil {
		x.reqCookie = cookieValue(r.all("cookie"), s.Cookie)
		if x.id == nil && x.reqCookie != "" {
			if user, ok := g.sessions.get(g.mac(x.reqCookie), now); ok {
				x.id = &Identity{Subject: user, Source: "session"}
			}
		}
		if strings.EqualFold(method, "POST") && path == s.LoginPath {
			x.login = true
		}
	}
	// Holders (BK-QC32): the device when the context names one; for a legacy session, the session and the account,
	// so a new login with the same stolen password does not escape the quarantine.
	switch {
	case x.id == nil:
	case x.id.Device != "":
		x.holders = []string{"d:" + x.id.Device}
	case x.id.Source == "session":
		x.holders = []string{"s:" + g.mac(x.reqCookie), "u:" + x.id.Subject}
	default:
		x.holders = []string{"u:" + x.id.Subject}
	}
	if len(x.holders) > 0 {
		x.holder = x.holders[0]
	}
	for _, h := range x.holders {
		if _, q := g.quarantine.get(h, now); q {
			g.emit(x, "-", "quarantined", "")
			return x, block(403) // BK-QC32
		}
	}
	x.route = g.cfg.route(path)
	v := pass()
	v.WantRequestBody = x.login
	if x.route != nil {
		v.StripAcceptEncoding, v.WantResponseBody = true, true
	}
	return x, v
}

// RequestBody reads the user name of a login form (BK-QC12).
func (g *Guard) RequestBody(x *Exchange, body []byte) {
	if !x.login || g.cfg.Session == nil {
		return
	}
	q, err := url.ParseQuery(string(body))
	if err != nil {
		return
	}
	x.user = strings.TrimSpace(q.Get(g.cfg.Session.UserField))
}

func headerOne(h [][2]string, name string) string {
	for _, kv := range h {
		if kv[0] == name {
			return kv[1]
		}
	}
	return ""
}

func headerAll(h [][2]string, name string) []string {
	var out []string
	for _, kv := range h {
		if kv[0] == name {
			out = append(out, kv[1])
		}
	}
	return out
}

func (g *Guard) loginSucceeded(status int, location string) bool {
	if status < 300 || status > 399 || location == "" {
		return false
	}
	u, err := url.Parse(location)
	if err != nil {
		return false
	}
	want := g.cfg.Session.SuccessLocation
	return u.Path == want || strings.HasSuffix(u.Path, "/"+want)
}

// family is the mode family a covered route answers to when its body cannot be read.
func (g *Guard) uninspectableMode(r *Route) Mode {
	m := g.Modes()
	if r.has(CrossAccount) || r.has(NoAnonymousData) {
		return m.Canary
	}
	return m.OwnerField
}

func (g *Guard) uninspectable(x *Exchange) Verdict {
	if g.uninspectableMode(x.route) == ModeEnforce {
		g.emit(x, "-", "uninspectable", "")
		x.blocked = true
		return block(403)
	}
	g.emit(x, "-", "uninspectable_would_block", "")
	return pass()
}

// ResponseHeaders binds a successful login and refuses a covered response that cannot be inspected (BK-QC14).
func (g *Guard) ResponseHeaders(x *Exchange, status int, h [][2]string) Verdict {
	if x.login && x.user != "" && g.loginSucceeded(status, headerOne(h, "location")) {
		c := cookieValue(lastFirst(headerAll(h, "set-cookie")), g.cfg.Session.Cookie)
		if c == "" {
			c = x.reqCookie
		}
		if c != "" {
			g.sessions.put(g.mac(c), x.user, g.clock().Add(g.cfg.Session.lifetime))
		}
	}
	if x.route == nil {
		return pass()
	}
	x.contentType = headerOne(h, "content-type")
	if enc := strings.ToLower(strings.TrimSpace(headerOne(h, "content-encoding"))); enc != "" && enc != "identity" {
		return g.uninspectable(x)
	}
	if cl := headerOne(h, "content-length"); cl != "" {
		if n, err := strconv.Atoi(cl); err == nil && n > g.cfg.MaxBody {
			return g.uninspectable(x)
		}
	}
	v := pass()
	v.WantResponseBody = true
	return v
}

// lastFirst reverses so the last Set-Cookie wins in cookieValue.
func lastFirst(s []string) []string {
	out := make([]string, len(s))
	for i := range s {
		out[len(s)-1-i] = s[i]
	}
	return out
}

type violation struct {
	rel   Relation
	owner string
	mode  Mode
}

// Evaluate returns the violations of the covered response body (output-content.md §1, BK-QC2x).
func (g *Guard) evaluate(x *Exchange, body []byte) []violation {
	r := x.route
	owners := g.owners.Load()
	modes := g.Modes()
	priv := x.id != nil && r.PrivilegedOK && owners.privileged[x.id.Subject]
	var out []violation
	seen := map[Relation]bool{}
	add := func(v violation) {
		if !seen[v.rel] {
			seen[v.rel] = true
			out = append(out, v)
		}
	}
	for _, list := range owners.FindCanaries(body) {
		if x.id == nil {
			if r.has(NoAnonymousData) {
				add(violation{NoAnonymousData, list[0], modes.Canary})
			}
			continue
		}
		if r.has(CrossAccount) && !priv && !owns(list, x.id.Subject) {
			add(violation{CrossAccount, list[0], modes.Canary})
		}
	}
	if r.has(OwnerField) && isJSON(x.contentType) {
		vals, _ := ownerValues(body, r.paths)
		for _, v := range vals {
			if x.id == nil {
				if r.has(NoAnonymousData) {
					add(violation{NoAnonymousData, v, modes.OwnerField})
				}
				continue
			}
			if !priv && !owners.sameAccount(x.id.Subject, v) {
				add(violation{OwnerField, v, modes.OwnerField})
			}
		}
	}
	return out
}

// ResponseBody decides on the buffered body of a covered response (BK-QC30..EG32).
func (g *Guard) ResponseBody(x *Exchange, body []byte) Verdict {
	if x.route == nil || x.blocked {
		return pass()
	}
	if len(body) > g.cfg.MaxBody {
		return g.uninspectable(x)
	}
	vs := g.evaluate(x, body)
	if len(vs) == 0 {
		return pass()
	}
	blocked, contain := false, false
	for _, v := range vs {
		if v.mode == ModeEnforce {
			blocked = true
			if v.rel != NoAnonymousData {
				contain = true
			}
		}
	}
	outcome := "would_block"
	if blocked {
		outcome = "blocked"
	}
	for _, v := range vs {
		g.emit(x, string(v.rel), outcome, v.owner)
	}
	if !blocked {
		return pass()
	}
	x.blocked = true
	if contain && len(x.holders) > 0 {
		for _, h := range x.holders {
			g.quarantine.put(h, "1", g.clock().Add(g.cfg.quarantine))
		}
		g.emit(x, "-", "quarantine_start", "")
	}
	return block(403)
}

// Quarantined is the number of holders in quarantine (including expired ones not yet looked up).
func (g *Guard) Quarantined() int { return g.quarantine.len() }
