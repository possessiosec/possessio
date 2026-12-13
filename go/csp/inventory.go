// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package csp

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// Item is one thing a page loads or runs, found by reading the HTML without changing it (BK-CP40).
type Item struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Kinds of inventory items. The candidate generator maps them to directives (BK-CP42).
const (
	KindScriptSrc    = "script-src"    // external script: same-origin path or foreign origin
	KindScriptInline = "script-inline" // inline script: 'sha256-…' of its text
	KindStyleSrc     = "style-src"
	KindStyleInline  = "style-inline" // inline <style>: 'sha256-…'
	KindStyleAttr    = "style-attr"   // style="…" attributes (count only)
	KindImgSrc       = "img-src"
	KindFrameSrc     = "frame-src"
	KindFormAction   = "form-action"
	KindObject       = "object"     // <object>/<embed>
	KindHandler      = "handler"    // on…= attribute name (needs 'unsafe-hashes', never proposed)
	KindJSURL        = "js-url"     // href="javascript:…" (never proposed)
	KindBase         = "base"       // <base href>
	KindMetaCSP      = "meta-csp"   // the page declares its own policy in a <meta>
	KindTruncated    = "truncated"  // the page passed maxBytes; the inventory is partial
	KindScriptDigest = "script-sha" // a script response: path and digest (from the script itself, BK-CP32)
)

var dataBlockTypes = map[string]bool{
	"application/json": true, "application/ld+json": true, "importmap": true, "speculationrules": true,
	"text/template": true, "text/x-template": true, "text/html": true, "text/plain": true,
}

// Hash is the CSP hash source of a text: 'sha256-<base64>'.
func Hash(text []byte) string {
	h := sha256.Sum256(text)
	return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
}

// Digest is the SHA-256 of a script, base64, as kept in Scripts.Approved.
func Digest(b []byte) string {
	h := sha256.Sum256(b)
	return base64.StdEncoding.EncodeToString(h[:])
}

// locate reduces a URL in a page to what the policy needs: same-origin as a path (no query), foreign as an origin.
func locate(raw, pageHost string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid"
	}
	switch strings.ToLower(u.Scheme) {
	case "":
		if u.Host == "" {
			p := u.EscapedPath()
			if p == "" {
				p = "/"
			}
			return p
		}
		return "https://" + strings.ToLower(u.Host) // protocol-relative
	case "http", "https", "ws", "wss":
		if strings.EqualFold(u.Host, pageHost) {
			p := u.EscapedPath()
			if p == "" {
				p = "/"
			}
			return p
		}
		return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	case "javascript":
		return "javascript:"
	default:
		return strings.ToLower(u.Scheme) + ":"
	}
}

// Inventory reads an HTML document and returns what it loads or runs. It never changes the bytes and stops at
// maxBytes (the result then carries a truncated item). The tokenizer is the Go team's (x/net/html); a malformed page
// yields what was read up to the error.
func Inventory(doc []byte, pageHost string, maxBytes int) []Item {
	return InventoryOf(doc, pageHost, maxBytes, "")
}

// Reflected reports whether a piece of a page came from the request that produced it: its text (spaces trimmed,
// at least 4 bytes) appears in the decoded request target. Such a piece is what a reflected injection looks like,
// and is never learned (BK-CP46).
func Reflected(piece, target string) bool {
	p := strings.ToLower(strings.TrimSpace(piece))
	return target != "" && len(p) >= 4 && strings.Contains(target, p)
}

// DecodeTarget is the request target as Reflected compares it: path and query, percent- and plus-decoded (twice,
// for double encoding), lower case, capped at 8 KiB.
func DecodeTarget(raw string) string {
	if len(raw) > 8<<10 {
		raw = raw[:8<<10]
	}
	t := raw
	for i := 0; i < 2; i++ {
		if d, err := url.QueryUnescape(t); err == nil {
			t = d
		}
	}
	return strings.ToLower(raw + "\x00" + t)
}

// InventoryOf is Inventory that leaves out every piece whose text was reflected from the request target (decoded
// with DecodeTarget): inline scripts and styles, sources, event handlers and javascript: links. A reflected handler
// would otherwise block the automatic promotion of the route (BK-CP46, BK-CP82).
func InventoryOf(doc []byte, pageHost string, maxBytes int, target string) []Item {
	seen := map[Item]bool{}
	var out []Item
	add := func(kind, value string) {
		if value == "" {
			return
		}
		it := Item{kind, clip(value)}
		if !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	if len(doc) > maxBytes {
		doc = doc[:maxBytes]
		add(KindTruncated, "maxBytes")
	}
	z := html.NewTokenizer(bytes.NewReader(doc))
	z.SetMaxBuf(maxBytes)
	inScript, inStyle := false, false
	var text bytes.Buffer
	styleAttrs := 0
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if styleAttrs > 0 {
				add(KindStyleAttr, "present")
			}
			return out
		case html.TextToken:
			if inScript || inStyle {
				text.Write(z.Raw())
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "script":
				if inScript && !Reflected(text.String(), target) {
					add(KindScriptInline, Hash(text.Bytes()))
				}
				inScript = false
				text.Reset()
			case "style":
				if inStyle && !Reflected(text.String(), target) {
					add(KindStyleInline, Hash(text.Bytes()))
				}
				inStyle = false
				text.Reset()
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				key := strings.ToLower(string(k))
				if strings.HasPrefix(key, "on") && len(key) > 2 && !Reflected(string(v), target) {
					add(KindHandler, key)
				}
				if key == "style" {
					styleAttrs++
				}
				if _, dup := attrs[key]; !dup {
					attrs[key] = string(v)
				}
			}
			for _, k := range []string{"href", "src", "action", "formaction"} {
				if v, ok := attrs[k]; ok && locate(v, pageHost) == "javascript:" && !Reflected(v, target) {
					add(KindJSURL, string(name))
				}
			}
			switch string(name) {
			case "script":
				if src, ok := attrs["src"]; ok {
					if !Reflected(src, target) {
						add(KindScriptSrc, locate(src, pageHost))
					}
				} else if !dataBlockTypes[strings.ToLower(strings.TrimSpace(attrs["type"]))] && tt == html.StartTagToken {
					inScript = true
					text.Reset()
				}
			case "style":
				if tt == html.StartTagToken {
					inStyle = true
					text.Reset()
				}
			case "link":
				rel := strings.ToLower(attrs["rel"])
				if Reflected(attrs["href"], target) {
					break
				}
				if strings.Contains(rel, "stylesheet") {
					add(KindStyleSrc, locate(attrs["href"], pageHost))
				}
				if strings.Contains(rel, "modulepreload") || (strings.Contains(rel, "preload") && strings.EqualFold(attrs["as"], "script")) {
					add(KindScriptSrc, locate(attrs["href"], pageHost))
				}
			case "img", "source", "input":
				if (string(name) == "input" && !strings.EqualFold(attrs["type"], "image")) || Reflected(attrs["src"], target) {
					break
				}
				add(KindImgSrc, locate(attrs["src"], pageHost))
			case "iframe", "frame":
				if !Reflected(attrs["src"], target) {
					add(KindFrameSrc, locate(attrs["src"], pageHost))
				}
			case "form":
				a := attrs["action"]
				if a == "" {
					a = "/"
				}
				if Reflected(a, target) {
					break
				}
				add(KindFormAction, locate(a, pageHost))
			case "object", "embed", "applet":
				add(KindObject, string(name))
			case "base":
				add(KindBase, locate(attrs["href"], pageHost))
			case "meta":
				if strings.EqualFold(attrs["http-equiv"], "content-security-policy") {
					add(KindMetaCSP, "present")
				}
			}
		}
	}
}

// ErrUnverifiable means the script could not be read in full in a form the edge can hash (BK-CP33).
var ErrUnverifiable = errors.New("csp: script cannot be verified")

// Decode returns the content of a response body under its Content-Encoding, reading at most max bytes of decoded
// content. Only identity, gzip and deflate are read; anything else (br, zstd, several codings) is unverifiable, and
// the edge asks the backend for gzip or identity on routes it checks (BK-CP34).
func Decode(encoding string, body []byte, max int) ([]byte, error) {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		if len(body) > max {
			return nil, ErrUnverifiable
		}
		return body, nil
	case "gzip", "x-gzip":
		g, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, ErrUnverifiable
		}
		g.Multistream(false)
		r = g
	case "deflate":
		// HTTP deflate is zlib in practice; raw deflate is also seen. Try zlib framing first.
		if len(body) >= 2 && (uint16(body[0])<<8|uint16(body[1]))%31 == 0 && body[0]&0x0f == 8 {
			r = flate.NewReader(bytes.NewReader(body[2:]))
		} else {
			r = flate.NewReader(bytes.NewReader(body))
		}
	default:
		return nil, ErrUnverifiable
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil || len(out) > max {
		return nil, ErrUnverifiable
	}
	return out, nil
}

// ScriptVerdict is what the edge does with a script response (BK-CP31..CP36).
type ScriptVerdict struct {
	Event  string // "", "script.changed", "script.unlisted", "script.unverifiable"
	Refuse bool
}

// CheckScript compares the digest of a script (empty when it could not be computed) with the approved list of the
// route. In monitor nothing is refused; in enforce a changed, unlisted (unless allowed) or unverifiable script is.
func CheckScript(r *Route, path, digest string) ScriptVerdict {
	if r == nil || r.Scripts.Mode == ScriptOff {
		return ScriptVerdict{}
	}
	enforce := r.Scripts.Mode == ScriptEnforce
	if digest == "" {
		return ScriptVerdict{"script.unverifiable", enforce}
	}
	ds, listed := r.Scripts.Approved[path]
	if !listed {
		return ScriptVerdict{"script.unlisted", enforce && r.Scripts.Unlisted != "allow"}
	}
	for _, d := range ds {
		if d == digest {
			return ScriptVerdict{}
		}
	}
	return ScriptVerdict{"script.changed", enforce}
}

// StripEncodings returns the Accept-Encoding value with only the codings the edge can verify (BK-CP34).
func StripEncodings(accept string) string {
	var keep []string
	for _, part := range strings.Split(accept, ",") {
		name := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		if name == "gzip" || name == "x-gzip" || name == "deflate" || name == "identity" {
			keep = append(keep, strings.TrimSpace(part))
		}
	}
	if len(keep) == 0 {
		return "identity"
	}
	return strings.Join(keep, ", ")
}
