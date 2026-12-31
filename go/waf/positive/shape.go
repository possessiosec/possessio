// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package positive is the positive model per route of possessio-waf (spec/suite/positive-model.md): it learns,
// from requests the gate allowed, what each route of each site accepts, and says what a request carries that was
// never seen. It reads the request only; the WAF decides what to do with the answer (observe or refuse).
//
// A request becomes a Shape first. A Shape carries no request value: values become a type, character classes, a
// length and a keyed hash, so the shape can be logged and learned offline (BK-PM3).
package positive

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Limits are what the model inspects. Anything above a limit is refused in every state that refuses, and never
// learned (BK-PM6): a request the model cannot read whole is not a request it can vouch for.
type Limits struct {
	MaxBody     int // body bytes; the WAF body limit
	MaxFields   int // values in one request (query, form, multipart parts, JSON leaves)
	MaxSegments int // path segments
	MaxName     int // bytes of a parameter name
	MaxParts    int // multipart parts
}

// DefaultLimits match the WAF reference configuration (64 KiB of body).
func DefaultLimits() Limits {
	return Limits{MaxBody: 64 << 10, MaxFields: 2048, MaxSegments: 64, MaxName: 256, MaxParts: 256}
}

// Request is what the model reads: Envoy's pseudo-headers, the other headers in lowercase, and the buffered body.
type Request struct {
	Site    string // :authority in lowercase without the port; the edge only lets listed sites through
	Method  string
	Path    string // :path, with the query
	Headers [][2]string
	Body    []byte
	// Provider is the provider in front of the edge, as the edge declared it, never as the request says (BK-PM39).
	Provider string
}

// SiteOf turns an :authority into the site key: lowercase, without the port, at most 255 bytes.
func SiteOf(authority string) string {
	h := strings.ToLower(authority)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	if len(h) > 255 {
		h = h[:255]
	}
	return h
}

// Value is what a shape keeps of one value.
type Value struct {
	Type    string   `json:"t"` // text, number, bool, null, object, list, file
	Classes []string `json:"c"` // character classes, sorted
	Len     int      `json:"n"` // bytes
	Int     bool     `json:"i"` // decimal integer, optional sign, up to 18 digits
	Hash    string   `json:"h"` // keyed hash of the value, for enumerations
}

// Shape is a request as the model sees it.
type Shape struct {
	Site        string             `json:"site"`
	Route       string             `json:"route"` // method, segment count and first segment (or {id})
	Media       string             `json:"media"`
	Encoding    string             `json:"enc"`
	Chunked     bool               `json:"chunked"`
	Fields      int                `json:"fields"`
	Parts       int                `json:"parts"`
	PartHeaders int                `json:"part_headers"`
	Lists       map[string]int     `json:"lists"`
	Headers     []string           `json:"headers"` // names of non-standard headers
	Values      map[string][]Value `json:"values"`
	// Dir and Ext are keyed hashes of the directory and of the extension of the path of a read; Static says the
	// extension is one of a static file. Files says the extractor recorded them: shapes logged by a version before
	// this one did not (BK-PM36, BK-PM38).
	Dir    string `json:"dir"`
	Ext    string `json:"ext"`
	Static bool   `json:"static"`
	Files  bool   `json:"files"`
	// Exact is the keyed hash of the whole path of a file learned by its exact name (BK-PM50); empty for any other.
	Exact string `json:"exact,omitempty"`
	// Invalid is set when the request does not decode; Limit when it is above a limit. Either is refused.
	Invalid string `json:"invalid"`
	Limit   string `json:"limit"`
}

// Extractor turns requests into shapes. Key keys the value hash; it is the deployment's secret, so a logged hash
// of a short value cannot be reversed by guessing.
type Extractor struct {
	Key    []byte
	Limits Limits
}

func (e Extractor) hash(s string) string {
	m := hmac.New(sha256.New, e.Key)
	m.Write([]byte(s))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

func (e Extractor) value(typ, s string) Value {
	return Value{Type: typ, Classes: Classes(s), Len: len(s), Int: isInt(s), Hash: e.hash(s)}
}

// standard are the headers of RFC 9110/9111 and Fetch; Sec-* counts as standard too.
var standard = map[string]bool{}

func init() {
	for _, h := range strings.Fields(`accept accept-charset accept-encoding accept-language accept-ranges age allow
	authorization cache-control connection content-disposition content-encoding content-language content-length
	content-location content-range content-type cookie date etag expect expires forwarded from host if-match
	if-modified-since if-none-match if-range if-unmodified-since keep-alive last-modified location max-forwards
	origin pragma priority proxy-authorization range referer retry-after te trailer transfer-encoding upgrade
	upgrade-insecure-requests user-agent via warning dnt purpose http2-settings`) {
		standard[h] = true
	}
}

func isStandard(h string) bool { return standard[h] || strings.HasPrefix(h, "sec-") }

// Envoy adds these before ext_proc sees the request; they are the edge's, never the client's.
var edgeHeaders = map[string]bool{"x-request-id": true, "x-forwarded-proto": true, "x-envoy-expected-rq-timeout-ms": true,
	"x-forwarded-for": true, "x-envoy-internal": true, "x-envoy-external-address": true}

// Extract decodes the request into a shape. A decoding failure or a limit does not stop it: it is recorded, and
// Judge refuses it.
func (e Extractor) Extract(r Request) Shape {
	l := e.Limits
	s := Shape{Site: r.Site, Lists: map[string]int{}, Values: map[string][]Value{}}
	add := func(name string, v Value) {
		if s.Limit != "" {
			return
		}
		if len(name) > l.MaxName {
			s.Limit = "name"
			return
		}
		if s.Fields >= l.MaxFields {
			s.Limit = "fields"
			return
		}
		s.Values[name] = append(s.Values[name], v)
		s.Fields++
	}
	target, query, _ := strings.Cut(r.Path, "?")
	target, _, _ = strings.Cut(target, "#")
	var segs []string
	if target != "/" && target != "" {
		segs = strings.Split(strings.TrimPrefix(target, "/"), "/")
	}
	if len(segs) > l.MaxSegments {
		s.Limit = "segments"
		segs = segs[:l.MaxSegments]
	}
	first := ""
	names := make([]string, 0, len(segs))
	for i, seg := range segs {
		d, err := url.PathUnescape(seg)
		if err != nil {
			s.Invalid = "path"
			d = seg
		}
		names = append(names, d)
		if i == 0 {
			if looksLikeID(d) {
				first = "{id}"
				add("@p0", e.value("text", d))
			} else {
				first = d
			}
			continue
		}
		add("@p"+strconv.Itoa(i), e.value("text", d))
	}
	e.file(&s, r.Method, names)
	if s.Invalid == "" && s.Limit == "" {
		s.Exact = e.exactFile(r, names)
	}
	s.Route = fmt.Sprintf("%s %d %q", r.Method, len(segs), first)
	if query != "" && form(query, func(k, v string) { add(k, e.value("text", v)) }) != nil {
		s.Invalid = "query"
	}
	var ctype string
	for _, h := range r.Headers {
		k := h[0]
		switch k {
		case "content-type":
			ctype = h[1]
		case "content-encoding":
			s.Encoding = strings.ToLower(strings.TrimSpace(h[1]))
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(h[1]), "chunked") {
				s.Chunked = true
			}
		}
		if !isStandard(k) && !edgeHeaders[k] && !providerHeader(r.Provider, k) {
			s.Headers = append(s.Headers, k)
		}
	}
	sort.Strings(s.Headers)
	s.Headers = dedup(s.Headers)
	if len(r.Body) == 0 && ctype == "" {
		s.Media = "-"
		return s
	}
	media, params, err := mime.ParseMediaType(ctype)
	switch {
	case ctype == "":
		media = ""
	case err != nil:
		s.Invalid = "content-type"
		media = "?"
	}
	s.Media = media
	if len(r.Body) > l.MaxBody {
		s.Limit = "body"
		return s
	}
	if s.Encoding != "" && s.Encoding != "identity" {
		// The model cannot read a compressed body; it refuses it instead of passing it unseen (BK-PM6).
		s.Limit = "encoding"
		return s
	}
	switch media {
	case "application/x-www-form-urlencoded":
		if form(string(r.Body), func(k, v string) { add(k, e.value("text", v)) }) != nil {
			s.Invalid = "form"
		}
	case "multipart/form-data":
		e.multipart(r.Body, params["boundary"], &s, add)
	case "application/json":
		v, err := jsonstrict.ParseValue(string(r.Body))
		if err != nil {
			s.Invalid = "json"
			break
		}
		e.flatten("$", v, &s, add)
	}
	return s
}

func (e Extractor) multipart(body []byte, boundary string, s *Shape, add func(string, Value)) {
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return
		}
		if err != nil {
			s.Invalid = "multipart"
			return
		}
		s.Parts++
		if s.Parts > e.Limits.MaxParts {
			s.Limit = "parts"
			return
		}
		if n := len(part.Header); n > s.PartHeaders {
			s.PartHeaders = n
		}
		data, err := io.ReadAll(part) // the body is already bounded by MaxBody
		if err != nil {
			s.Invalid = "multipart"
			return
		}
		if fn := part.FileName(); fn != "" {
			add(part.FormName(), e.value("file", fn))
			add(part.FormName()+"#type", e.value("text", part.Header.Get("Content-Type")))
		} else {
			add(part.FormName(), e.value("text", string(data)))
		}
	}
}

func (e Extractor) flatten(name string, v any, s *Shape, add func(string, Value)) {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			add(name, e.value("object", ""))
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			e.flatten(name+"."+k, x[k], s, add)
		}
	case []any:
		if len(x) > s.Lists[name] {
			s.Lists[name] = len(x)
		}
		if len(x) == 0 {
			add(name, e.value("list", ""))
		}
		for _, el := range x {
			e.flatten(name+"[]", el, s, add)
		}
	case string:
		add(name, e.value("text", x))
	case int64:
		add(name, e.value("number", strconv.FormatInt(x, 10)))
	case float64:
		add(name, e.value("number", strconv.FormatFloat(x, 'g', -1, 64)))
	case bool:
		add(name, e.value("bool", strconv.FormatBool(x)))
	case nil:
		add(name, e.value("null", ""))
	}
}

// form decodes a=b&c=d with QueryUnescape ("+" is a space); a pair without "=" is a name with an empty value.
func form(s string, add func(k, v string)) error {
	for _, pair := range strings.Split(s, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		dk, err1 := url.QueryUnescape(k)
		dv, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			return fmt.Errorf("escape")
		}
		add(dk, dv)
	}
	return nil
}

func dedup(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// looksLikeID: digits only, a UUID, or a run of 16 or more ASCII letters and digits with at least one digit (a
// hash, a session token in the path). Such a first segment is a value, not a route (fix B).
func looksLikeID(s string) bool {
	if s == "" {
		return false
	}
	if isInt(s) && s[0] != '-' || isUUID(s) {
		return true
	}
	run, digit := 0, false
	for i := 0; i <= len(s); i++ {
		c := byte(0)
		if i < len(s) {
			c = s[i]
		}
		switch {
		case c >= '0' && c <= '9':
			run++
			digit = true
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			run++
		default:
			if run >= 16 && digit {
				return true
			}
			run, digit = 0, false
		}
	}
	return false
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func isInt(s string) bool {
	s = strings.TrimPrefix(s, "-")
	if s == "" || len(s) > 18 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Character classes of a decoded value.
const (
	ClassDigit   = "digit"
	ClassLower   = "lower"
	ClassUpper   = "upper"
	ClassSpace   = "space"
	ClassControl = "control"
	ClassLetter  = "letter" // a letter outside ASCII
	ClassMark    = "mark"   // a combining mark (a decomposed accent)
	ClassOther   = "other"  // anything else outside ASCII: symbols, emoji, special spaces
	ClassUTF8    = "utf8"   // invalid UTF-8
)

// Classes returns the sorted character classes of s. ASCII punctuation is one class per character ("p:" + it).
func Classes(s string) []string {
	c := map[string]bool{}
	if !utf8.ValidString(s) {
		c[ClassUTF8] = true
	}
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			// counted as invalid UTF-8 above
		case r >= '0' && r <= '9':
			c[ClassDigit] = true
		case r >= 'a' && r <= 'z':
			c[ClassLower] = true
		case r >= 'A' && r <= 'Z':
			c[ClassUpper] = true
		case r == ' ':
			c[ClassSpace] = true
		case r < 0x20 || r == 0x7f:
			c[ClassControl] = true
		case r < 0x80:
			c["p:"+string(r)] = true
		case unicode.IsLetter(r):
			c[ClassLetter] = true
		case unicode.Is(unicode.M, r):
			c[ClassMark] = true
		default:
			c[ClassOther] = true
		}
	}
	out := make([]string, 0, len(c))
	for k := range c {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
