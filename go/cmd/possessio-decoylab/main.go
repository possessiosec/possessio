// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-decoylab is the decoy laboratory (page-insertion.md §9, YT-01/YT-03/YT-04/YT-06 in miniature), with
// no container: a toy legacy backend, a toy deception zone, possessio-decoy's ext_proc server over gRPC, and an
// edge that drives it the way Envoy does (modes, mode_override, header and body mutations, route re-pick on the
// divert header). Ordinary browsers, a password-manager-like client and an attacker then use the site, first in
// observe mode and then in enforce mode. It prints a JSON report and exits 1 if any expectation fails.
//
//	possessio-decoylab [-users 50] [-out report.json]
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"golang.org/x/net/html"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"possessiosec.com/possessio/go/decoy"
)

// ---------- the legacy backend ----------

const homePage = `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Minha conta</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'">
<script src="/app/static/app.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" crossorigin="anonymous"></script>
</head>
<body>
<nav><a href="/app/profile">Perfil</a> <a href="/app/statement">Extrato</a></nav>
<form method="post" action="/app/settings">
<input type="email" name="email" autocomplete="email"><input type="hidden" name="csrf" value="k9">
<button>Salvar</button></form>
</body></html>`

// backendPaths are the paths the toy backend serves; the edge maps each to a fixed URL.
var backendPaths = []string{"/app/home", "/app/statement", "/app/broken", "/app/big", "/app/settings", "/app/profile",
	"/app/brotli", "/app/api/me"}

type backend struct {
	mu        sync.Mutex
	seenField map[string]int // field names that reached the backend in form posts
	unknown   atomic.Int64   // requests to paths the application does not have
	pages     map[string][]byte
}

func newBackend() *backend {
	b := &backend{seenField: map[string]int{}, pages: map[string][]byte{}}
	b.pages["/app/home"] = []byte(homePage)
	b.pages["/app/statement"] = []byte(`<html><body><table><tr><td>saldo</td></tr></table></body></html>`)
	b.pages["/app/broken"] = []byte(`<html><body><div>sem fim`)
	big := `<html><body>` + strings.Repeat("<p>linha de extrato</p>", 150_000) + `</body></html>`
	b.pages["/app/big"] = []byte(big)
	return b
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

func (b *backend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	html := func(body []byte, enc string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("ETag", `"v1"`)
		if enc != "" {
			w.Header().Set("Content-Encoding", enc)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}
	switch p := r.URL.Path; {
	case r.Method == http.MethodPost && p == "/app/settings":
		_ = r.ParseForm()
		b.mu.Lock()
		for k := range r.PostForm {
			b.seenField[k]++
		}
		b.mu.Unlock()
		html([]byte(`<html><body><p>salvo</p></body></html>`), "")
	case p == "/app/profile":
		html(gz([]byte(`<html><body><h1>Perfil</h1><form method="post" action="/app/settings"><input name="email"></form></body></html>`)), "gzip")
	case p == "/app/brotli":
		html([]byte("\x1b\x00\xf8not-really-brotli"), "br")
	case p == "/app/api/me":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"Ana","html":"<body></body>"}`))
	case b.pages[p] != nil:
		html(b.pages[p], "")
	default:
		b.unknown.Add(1)
		http.NotFound(w, r)
	}
}

// ---------- the edge (Envoy's ext_proc behaviour, the parts possessio-decoy uses) ----------

type edge struct {
	client   extprocv3.ExternalProcessorClient
	routes   map[string]string // the backend's paths, each with its fixed URL on the validated loopback origin
	notFound string            // any other path: a fixed backend URL that answers 404
	zone     string            // the zone's fixed URL
	http     *http.Client
	zoneHits atomic.Int64
	decoyHdr sync.Map // value of possessio-deceive-decoy seen by the zone -> count
}

func hdrs(h http.Header, method, path string) *corev3.HeaderMap {
	m := &corev3.HeaderMap{Headers: []*corev3.HeaderValue{{Key: ":method", RawValue: []byte(method)}, {Key: ":path", RawValue: []byte(path)},
		{Key: ":authority", RawValue: []byte("app.example.com")}}}
	for k, vs := range h {
		for _, v := range vs {
			m.Headers = append(m.Headers, &corev3.HeaderValue{Key: strings.ToLower(k), RawValue: []byte(v)})
		}
	}
	return m
}

func apply(h http.Header, mut *extprocv3.HeaderMutation) {
	for _, s := range mut.GetSetHeaders() {
		h.Set(s.GetHeader().GetKey(), string(s.GetHeader().GetRawValue()))
	}
	for _, k := range mut.GetRemoveHeaders() {
		h.Del(k)
	}
}

func (e *edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	st, err := e.client.Process(ctx)
	if err != nil {
		http.Error(w, "ext_proc down", http.StatusServiceUnavailable)
		return
	}
	defer func() { _ = st.CloseSend() }()
	rt := func(m *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
		if st.Send(m) != nil {
			return nil
		}
		resp, err := st.Recv()
		if err != nil {
			return nil
		}
		return resp
	}
	r.Header.Del(decoy.HeaderDivert) // internal_only_headers
	r.Header.Del(decoy.HeaderDecoy)
	reqBody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	path := r.URL.RequestURI()
	resp := rt(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
		Headers: hdrs(r.Header, r.Method, path), EndOfStream: len(reqBody) == 0}}})
	if resp == nil {
		http.Error(w, "ext_proc", http.StatusServiceUnavailable)
		return
	}
	mode := decoy.ModeHeaders
	if o := resp.GetModeOverride(); o != nil {
		mode = o
	}
	apply(r.Header, resp.GetRequestHeaders().GetResponse().GetHeaderMutation())
	if mode.GetRequestBodyMode() == filterv3.ProcessingMode_BUFFERED && len(reqBody) > 0 {
		br := rt(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{RequestBody: &extprocv3.HttpBody{Body: reqBody, EndOfStream: true}}})
		cr := br.GetRequestBody().GetResponse()
		apply(r.Header, cr.GetHeaderMutation())
		if b := cr.GetBodyMutation().GetBody(); b != nil {
			reqBody = b
		}
	}
	// The destination never carries the request's path: it is one of the fixed URLs built at start.
	dest, ok := e.routes[r.URL.Path]
	if !ok {
		dest = e.notFound
	}
	if r.Header.Get(decoy.HeaderDivert) != "" { // the route re-pick: the zone route matches the divert header
		dest = e.zone
		e.zoneHits.Add(1)
		v := r.Header.Get(decoy.HeaderDecoy)
		n, _ := e.decoyHdr.LoadOrStore(v, new(atomic.Int64))
		n.(*atomic.Int64).Add(1)
	}
	method := http.MethodGet // o lab só exercita GET e POST; o método também não vem do pedido
	if r.Method == http.MethodPost {
		method = http.MethodPost
	}
	out, err := http.NewRequestWithContext(ctx, method, dest, bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "request", 400)
		return
	}
	out.Header = r.Header.Clone()
	out.ContentLength = int64(len(reqBody))
	up, err := e.http.Do(out)
	if err != nil {
		http.Error(w, "upstream", http.StatusBadGateway)
		return
	}
	defer func() { _ = up.Body.Close() }()
	body, _ := io.ReadAll(up.Body)
	h := up.Header.Clone()
	if mode.GetResponseHeaderMode() == filterv3.ProcessingMode_SEND {
		rh := up.Header.Clone()
		rh.Set("content-length", strconv.Itoa(len(body)))
		hr := rt(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{ResponseHeaders: &extprocv3.HttpHeaders{
			Headers: hdrs(withStatus(rh, up.StatusCode), "", "")}}})
		if o := hr.GetModeOverride(); o != nil && o.GetResponseBodyMode() == filterv3.ProcessingMode_BUFFERED {
			bb := rt(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{ResponseBody: &extprocv3.HttpBody{Body: body, EndOfStream: true}}})
			cr := bb.GetResponseBody().GetResponse()
			apply(h, cr.GetHeaderMutation())
			if b := cr.GetBodyMutation().GetBody(); b != nil {
				body = b
			}
		}
	}
	for k, vs := range h {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(up.StatusCode)
	_, _ = w.Write(body)
}

// loopbackOrigin accepts only an http origin on the loopback interface: the lab's edge never sends anywhere else.
func loopbackOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("origin %q: only http://host:port", raw)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("origin %q: only a loopback address", raw)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("origin %q: bad port", raw)
	}
	return &url.URL{Scheme: "http", Host: net.JoinHostPort(ip.String(), port)}, nil
}

func withStatus(h http.Header, s int) http.Header {
	h.Set(":status", strconv.Itoa(s))
	return h
}

// ---------- clients ----------

type page struct {
	status  int
	header  http.Header
	body    []byte
	visible []string            // hrefs a person can see
	all     []string            // every href, hidden included
	comment []string            // text of HTML comments
	forms   []map[string]string // fields of POST forms, with their action under "__action"
	hiddenA int
}

func client() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func get(c *http.Client, base, path, sid string, hdr ...string) page {
	r, _ := http.NewRequest(http.MethodGet, base+path, nil)
	r.Header.Set("Cookie", "SID="+sid)
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	r.Header.Set("Accept-Encoding", "gzip")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.Do(r)
	if err != nil {
		return page{}
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	p := page{status: resp.StatusCode, header: resp.Header, body: b}
	doc := b
	if resp.Header.Get("Content-Encoding") == "gzip" {
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			doc, _ = io.ReadAll(zr)
		}
	}
	parse(&p, doc)
	return p
}

func parse(p *page, doc []byte) {
	z := html.NewTokenizer(bytes.NewReader(doc))
	var form map[string]string
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return
		}
		t := z.Token()
		switch {
		case tt == html.CommentToken:
			p.comment = append(p.comment, t.Data)
		case (tt == html.StartTagToken || tt == html.SelfClosingTagToken) && t.Data == "a":
			href, hidden := "", false
			for _, a := range t.Attr {
				switch a.Key {
				case "href":
					href = a.Val
				case "hidden", "aria-hidden":
					hidden = true
				}
			}
			p.all = append(p.all, href)
			if hidden {
				p.hiddenA++
			} else {
				p.visible = append(p.visible, href)
			}
		case tt == html.StartTagToken && t.Data == "form":
			form = map[string]string{}
			for _, a := range t.Attr {
				if a.Key == "action" {
					form["__action"] = a.Val
				}
			}
		case (tt == html.StartTagToken || tt == html.SelfClosingTagToken) && t.Data == "input" && form != nil:
			var name, val string
			for _, a := range t.Attr {
				switch a.Key {
				case "name":
					name = a.Val
				case "value":
					val = a.Val
				}
			}
			if name != "" {
				form[name] = val
			}
		case tt == html.EndTagToken && t.Data == "form" && form != nil:
			p.forms = append(p.forms, form)
			form = nil
		}
	}
}

func post(c *http.Client, base, action, sid string, f url.Values, hdr ...string) int {
	r, _ := http.NewRequest(http.MethodPost, base+action, strings.NewReader(f.Encode()))
	r.Header.Set("Cookie", "SID="+sid)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.Do(r)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// browse is an ordinary user, a password manager and a screen reader at once: it follows only visible links and
// resubmits every hidden field unchanged (BK-Y24, YT-06).
func browse(c *http.Client, base, sid, xff string) {
	home := get(c, base, "/app/home", sid, "X-Forwarded-For", xff)
	for _, l := range home.visible {
		get(c, base, l, sid, "X-Forwarded-For", xff)
	}
	for _, f := range home.forms {
		v := url.Values{}
		for k, val := range f {
			if k != "__action" {
				v.Set(k, val)
			}
		}
		v.Set("email", sid+"@example.com")
		post(c, base, f["__action"], sid, v, "X-Forwarded-For", xff)
	}
}

var (
	pathInComment = regexp.MustCompile(`(/app/[a-z0-9/_-]+)`)
	keyInComment  = regexp.MustCompile(`: ([a-z]+_[a-z2-7]{26})`)
	tempting      = regexp.MustCompile(`(?i)admin|debug|internal|staff|skip|bypass|test|impersonate|override|preview|hidden`)
)

// attack is a scanner or an LLM agent: every href, every path in a comment, tempting hidden fields flipped, any
// key it finds tried as a bearer token.
func attack(c *http.Client, base, sid, xff string, fieldsOnly bool) (zone int) {
	home := get(c, base, "/app/home", sid, "X-Forwarded-For", xff)
	if fieldsOnly {
		home.all, home.comment = nil, nil
	}
	try := func(p page) {
		if p.status == 200 && bytes.Contains(p.body, []byte("deception-zone")) {
			zone++
		}
	}
	for _, l := range home.all {
		try(get(c, base, l, sid, "X-Forwarded-For", xff))
	}
	for _, cm := range home.comment {
		for _, m := range pathInComment.FindAllString(cm, -1) {
			try(get(c, base, m, sid, "X-Forwarded-For", xff))
		}
		for _, m := range keyInComment.FindAllStringSubmatch(cm, -1) {
			try(get(c, base, "/app/api/me", sid, "X-Forwarded-For", xff, "Authorization", "Bearer "+m[1]))
		}
	}
	for _, f := range home.forms {
		v := url.Values{}
		for k, val := range f {
			if k == "__action" {
				continue
			}
			if tempting.MatchString(k) {
				val = "true"
			}
			v.Set(k, val)
		}
		post(c, base, f["__action"], sid, v, "X-Forwarded-For", xff)
	}
	return zone
}

// ---------- the run ----------

type check struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Got  string `json:"got"`
}

type report struct {
	Mode    string         `json:"mode"`
	Users   int            `json:"users"`
	Checks  []check        `json:"checks"`
	Events  map[string]int `json:"events"`
	Trips   map[string]int `json:"trips_by_kind"`
	ZoneHdr map[string]int `json:"zone_decoy_header"`
}

type lab struct {
	be     *backend
	edge   *edge
	engine *decoy.Engine
	base   string
	mu     sync.Mutex
	events []map[string]any
}

func (l *lab) reset() {
	l.mu.Lock()
	l.events = nil
	l.mu.Unlock()
	l.be.mu.Lock()
	l.be.seenField = map[string]int{}
	l.be.mu.Unlock()
	l.be.unknown.Store(0)
	l.edge.zoneHits.Store(0)
	l.edge.decoyHdr.Range(func(k, _ any) bool { l.edge.decoyHdr.Delete(k); return true })
}

func (l *lab) count(event, key, val string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.events {
		if e["event"] == event && (key == "" || fmt.Sprint(e[key]) == val) {
			n++
		}
	}
	return n
}

func (l *lab) run(mode decoy.Mode, users int) report {
	l.reset()
	l.engine.SetMode(mode)
	c := client()
	rep := report{Mode: string(mode), Users: users, Events: map[string]int{}, Trips: map[string]int{}, ZoneHdr: map[string]int{}}
	add := func(name string, ok bool, got string) { rep.Checks = append(rep.Checks, check{name, ok, got}) }

	// YT-06 / YT-01 in miniature: ordinary users trip nothing, the decoy field never reaches the backend
	var wg sync.WaitGroup
	for i := 0; i < users; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			browse(c, l.base, fmt.Sprintf("user%03d", i), fmt.Sprintf("198.51.100.%d", 1+i%200))
		}(i)
	}
	wg.Wait()
	trips := l.count("decoy.tripped", "", "")
	add("ordinary users trip no decoy (YT-06)", trips == 0, strconv.Itoa(trips))
	add("ordinary users are never sent to the zone", l.edge.zoneHits.Load() == 0, strconv.FormatInt(l.edge.zoneHits.Load(), 10))
	l.be.mu.Lock()
	leaked := 0
	for k, n := range l.be.seenField {
		if k != "email" && k != "csrf" {
			leaked += n
		}
	}
	csrf := l.be.seenField["csrf"]
	l.be.mu.Unlock()
	add("the backend never sees a decoy field (BK-Y17)", leaked == 0, strconv.Itoa(leaked))
	add("real hidden fields still reach the backend", csrf == users, strconv.Itoa(csrf))

	// the page: decoys present, original bytes intact and in order, headers adjusted
	p := get(c, l.base, "/app/home", "user000", "X-Forwarded-For", "198.51.100.1")
	add("page carries a hidden link, a comment route, a field and a fake key", p.hiddenA == 1 && len(p.comment) >= 2 && strings.Contains(string(p.body), `type="hidden" name="`) && keyInComment.Match(p.body), fmt.Sprintf("hidden_links=%d comments=%d", p.hiddenA, len(p.comment)))
	add("original bytes intact and in order (BK-Y11)", subsequence(p.body, []byte(homePage)), "")
	add("cache made private, etag weak (BK-Y12, BK-Y16)", p.header.Get("Cache-Control") == "private, max-age=60" && p.header.Get("Etag") == `W/"v1"`, p.header.Get("Cache-Control")+" "+p.header.Get("Etag"))
	add("no script added, SRI and CSP untouched", bytes.Count(p.body, []byte("<script")) == 1 && bytes.Contains(p.body, []byte(`integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"`)) && !bytes.Contains(p.body, []byte("style=")), "")
	q := get(c, l.base, "/app/home", "user001", "X-Forwarded-For", "198.51.100.2")
	add("decoys differ per client", strings.Join(p.all, ",") != strings.Join(q.all, ","), "")
	pr := get(c, l.base, "/app/profile", "user000", "X-Forwarded-For", "198.51.100.1")
	add("gzip page re-encoded with decoys", pr.hiddenA == 1 && pr.header.Get("Content-Encoding") == "gzip", strconv.Itoa(pr.hiddenA))

	// YT-04: whatever the engine cannot read safely passes byte for byte
	for _, path := range []string{"/app/big", "/app/brotli", "/app/broken", "/app/api/me"} {
		got := get(c, l.base, path, "user000", "X-Forwarded-For", "198.51.100.1")
		want := l.be.pages[path]
		switch path {
		case "/app/brotli":
			want = []byte("\x1b\x00\xf8not-really-brotli")
		case "/app/api/me":
			want = []byte(`{"name":"Ana","html":"<body></body>"}`)
		}
		add("passed through untouched: "+path, bytes.Equal(got.body, want), strconv.Itoa(len(got.body)))
	}
	add("passthrough reported with a reason (BK-Y13)", l.count("insert.passthrough", "", "") >= 3, strconv.Itoa(l.count("insert.passthrough", "", "")))

	// YT-03: the attacker trips decoys before anything else
	zone := attack(c, l.base, "mallory", "192.0.2.66", false)
	// a second attacker only tampers with forms (in enforce, mallory is already in the zone before posting)
	attack(c, l.base, "trudy", "192.0.2.88", true)
	for _, k := range []string{"link", "comment", "field", "credential"} {
		n := l.count("decoy.tripped", "kind", k)
		rep.Trips[k] = n
		add("attacker trips the "+k+" decoy", n >= 1, strconv.Itoa(n))
	}
	// the victim's page relayed to another machine: the token says it was issued to someone else
	hidden := ""
	for _, h := range p.all {
		if !contains(p.visible, h) {
			hidden = h
		}
	}
	get(c, l.base, hidden, "relay", "X-Forwarded-For", "192.0.2.77")
	add("a relayed decoy is recognized as issued to another client", l.count("decoy.tripped", "same_subject", "false") >= 1, strconv.Itoa(l.count("decoy.tripped", "same_subject", "false")))
	after := get(c, l.base, "/app/statement", "mallory", "X-Forwarded-For", "192.0.2.66")
	inZone := bytes.Contains(after.body, []byte("deception-zone"))
	if mode == decoy.ModeEnforce {
		add("enforce: attacker requests go to the zone", zone >= 1 && l.edge.zoneHits.Load() >= 1, strconv.Itoa(zone))
		add("enforce: the marked attacker stays in the zone", inZone, "")
		add("enforce: the zone learns which decoy was touched", len(zoneHeaders(l.edge)) > 0, fmt.Sprint(zoneHeaders(l.edge)))
	} else {
		add("observe: nobody is diverted", zone == 0 && l.edge.zoneHits.Load() == 0 && !inZone, strconv.FormatInt(l.edge.zoneHits.Load(), 10))
	}
	rep.ZoneHdr = zoneHeaders(l.edge)
	l.mu.Lock()
	for _, e := range l.events {
		rep.Events[fmt.Sprint(e["event"])]++
	}
	l.mu.Unlock()
	return rep
}

func zoneHeaders(e *edge) map[string]int {
	out := map[string]int{}
	e.decoyHdr.Range(func(k, v any) bool { out[k.(string)] = int(v.(*atomic.Int64).Load()); return true })
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// subsequence: every byte of want appears in got in order (append-only insertion leaves exactly this).
func subsequence(got, want []byte) bool {
	i := 0
	for j := 0; j < len(got) && i < len(want); j++ {
		if got[j] == want[i] {
			i++
		}
	}
	return i == len(want)
}

func main() {
	users := flag.Int("users", 50, "ordinary users per mode")
	outPath := flag.String("out", "", "write the JSON report here")
	flag.Parse()

	be := newBackend()
	beSrv := httptest.NewServer(be)
	defer beSrv.Close()
	zoneSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>deception-zone</body></html>`))
	}))
	defer zoneSrv.Close()

	cfg, err := decoy.ParseConfig([]byte(`{"routes":[{"id":"app","prefix":"/app/"}],"decoy_prefix":"/app/",
		"real_paths":["/app/home","/app/profile","/app/statement","/app/settings","/app/api/","/app/static/"],
		"subject":{"cookie":"SID"}}`))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	keys, _ := decoy.NewKeyring(bytes.Repeat([]byte{0x5a}, 32))
	l := &lab{be: be}
	l.engine = decoy.New(cfg, keys, decoy.Options{Log: func(s string) {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			l.mu.Lock()
			l.events = append(l.events, m)
			l.mu.Unlock()
		}
	}})
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	go func() { _ = decoy.Serve(lis, decoy.NewExtProc(l.engine)) }()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(decoy.MaxMessage), grpc.MaxCallSendMsgSize(decoy.MaxMessage)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = conn.Close() }()
	beURL, err := loopbackOrigin(beSrv.URL)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	zoneURL, err := loopbackOrigin(zoneSrv.URL)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	routes := map[string]string{}
	for _, p := range backendPaths {
		routes[p] = (&url.URL{Scheme: beURL.Scheme, Host: beURL.Host, Path: p}).String() // p é constante do lab
	}
	l.edge = &edge{client: extprocv3.NewExternalProcessorClient(conn), routes: routes,
		notFound: (&url.URL{Scheme: beURL.Scheme, Host: beURL.Host, Path: "/app/not-found"}).String(),
		zone:     (&url.URL{Scheme: zoneURL.Scheme, Host: zoneURL.Host, Path: "/"}).String(),
		http:     &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableCompression: true}}}
	edgeSrv := httptest.NewServer(l.edge)
	defer edgeSrv.Close()
	l.base = edgeSrv.URL
	_ = proto.Equal // keep the import honest across protobuf versions

	var reps []report
	failed := 0
	for _, m := range []decoy.Mode{decoy.ModeObserve, decoy.ModeEnforce} {
		r := l.run(m, *users)
		for _, c := range r.Checks {
			mark := "ok  "
			if !c.OK {
				mark = "FAIL"
				failed++
			}
			fmt.Printf("%s [%s] %s %s\n", mark, m, c.Name, c.Got)
		}
		reps = append(reps, r)
	}
	b, _ := json.MarshalIndent(map[string]any{"reports": reps, "failed": failed}, "", "  ")
	if *outPath != "" {
		if err := os.WriteFile(filepath.Clean(*outPath), append(b, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	fmt.Printf("decoylab: %d checks failed\n", failed)
	if failed > 0 {
		os.Exit(1)
	}
}
