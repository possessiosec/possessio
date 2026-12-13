// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"mime"
	"strconv"
	"strings"
)

// Response is what the edge does with a response.
type Response struct {
	Buffer     bool        // ResponseHeaders: buffer the body, it is a candidate for insertion
	Body       []byte      // ResponseBody: the new body; nil = pass the original
	SetHeaders [][2]string // with Body: content-length, etag, cache-control
}

// charsetOK: the decoys are ASCII, so the document must be in an ASCII-compatible encoding.
func charsetOK(cs string) bool {
	cs = strings.ToLower(strings.TrimSpace(cs))
	switch {
	case cs == "", cs == "utf-8", cs == "utf8", cs == "us-ascii", cs == "ascii":
		return true
	case strings.HasPrefix(cs, "iso-8859-"), strings.HasPrefix(cs, "windows-125"):
		return true
	}
	return false
}

// integrity headers that cover the representation: a changed body would contradict them (BK-Y12).
var integrityHeaders = []string{"content-md5", "digest", "content-digest", "repr-digest"}

// ResponseHeaders decides whether the response is a candidate (BK-Y10, BK-Y12, BK-Y16): status 200, text/html in
// an ASCII-compatible charset, a known length within the limit, an encoding the engine re-encodes, no integrity
// header over the body and no "no-transform".
func (e *Engine) ResponseHeaders(x *Exchange, status int, h [][2]string) (r Response) {
	defer func() {
		if recover() != nil {
			r = Response{}
		}
	}()
	if x == nil || !x.watch || x.method != "GET" || e.Mode() == ModeOff {
		return Response{}
	}
	reason := ""
	ct, params, err := mime.ParseMediaType(one(h, "content-type"))
	cl, clErr := strconv.Atoi(one(h, "content-length"))
	switch {
	case status != 200:
		return Response{} // not a page: nothing to report
	case err != nil || ct != "text/html":
		return Response{} // not HTML: never touched, never reported (JSON, API, assets)
	case !charsetOK(params["charset"]):
		reason = ReasonCharset
	case clErr != nil || cl <= 0:
		reason = "no-length"
	case cl > e.cfg.MaxBytes:
		reason = ReasonTooLarge
	case !codecOK(one(h, "content-encoding")):
		reason = ReasonEncoding
	case strings.Contains(strings.ToLower(one(h, "cache-control")), "no-transform"):
		reason = "no-transform"
	case len(all(h, "content-range")) > 0:
		reason = "range"
	}
	for _, n := range integrityHeaders {
		if reason == "" && one(h, n) != "" {
			reason = "integrity"
		}
	}
	if reason != "" {
		e.pass(x, reason)
		return Response{}
	}
	x.enc = one(h, "content-encoding")
	x.headers = h
	return Response{Buffer: true}
}

func (e *Engine) pass(x *Exchange, reason string) {
	e.passthrough.Add(1)
	e.log(e.event("insert.passthrough", x, map[string]any{"reason": reason}))
}

// ResponseBody inserts the decoys into a buffered candidate. Any failure passes the original (BK-Y13).
func (e *Engine) ResponseBody(x *Exchange, body []byte) (r Response) {
	defer func() {
		if recover() != nil {
			e.pass(x, ReasonTokenizer)
			r = Response{}
		}
	}()
	if x == nil || x.headers == nil || e.Mode() == ModeOff {
		return Response{}
	}
	doc, err := decode(x.enc, body, e.cfg.MaxBytes)
	if err != nil {
		e.pass(x, ReasonEncoding)
		return Response{}
	}
	p := e.gen.Plan(x.subject, Day(e.clock()))
	if x.route != nil && x.route.NoFields {
		p.Field = ""
	}
	in := Inject(doc, p, Limits{MaxBytes: e.cfg.MaxBytes, MaxDepth: e.cfg.MaxDepth})
	for _, f := range in.Fields {
		e.gen.real.add(f) // names the backend uses never become decoys, never trip (BK-Y25)
	}
	if in.Reason != "" {
		e.pass(x, in.Reason)
		return Response{}
	}
	out, err := encode(x.enc, in.Body)
	if err != nil {
		e.pass(x, ReasonEncoding)
		return Response{}
	}
	e.inserted.Add(1)
	set := [][2]string{{"content-length", strconv.Itoa(len(out))}}
	if et := one(x.headers, "etag"); et != "" && !strings.HasPrefix(et, "W/") {
		set = append(set, [2]string{"etag", "W/" + et})
	}
	if cc, changed := privateCache(one(x.headers, "cache-control")); changed {
		set = append(set, [2]string{"cache-control", cc})
	}
	return Response{Body: out, SetHeaders: set}
}

// privateCache makes a response with per-subject values uncacheable by shared caches (BK-Y16).
func privateCache(cc string) (string, bool) {
	var keep []string
	for _, d := range strings.Split(cc, ",") {
		d = strings.TrimSpace(d)
		name, _, _ := strings.Cut(strings.ToLower(d), "=")
		switch name {
		case "":
			continue
		case "private", "no-store":
			return cc, false
		case "public", "s-maxage", "proxy-revalidate":
			continue
		}
		keep = append(keep, d)
	}
	return strings.Join(append([]string{"private"}, keep...), ", "), true
}
