// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/url"
	"strings"
	"unicode/utf8"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Engine.IO long polling (BK-WAF70, BK-WAF71). A socket.io client in the browser sends its messages with
// POST /socket.io/ and Content-Type text/plain. CRS rule 920420 refuses that type, and rightly so in general: no body
// processor reads text/plain, so its content would reach the backend uninspected. Removing the rule on the route
// would open exactly that hole. Instead, a request that is an Engine.IO v4 polling POST, and nothing else, is shown
// to the engines as what it carries: the packets are decoded and presented as a JSON body, which every rule inspects.
// No rule is removed and the request the backend receives does not change. Whatever does not decode under the strict
// grammar below keeps its own Content-Type and body, so 920420 refuses it as before.

const (
	engineIOPath      = "/socket.io/"
	engineIOSeparator = "\x1e" // between the packets of one payload
	// maxEngineIOPackets bounds the work of one body; a browser flushes a handful of packets per POST.
	maxEngineIOPackets = 128
	// maxOpaqueToken bounds the session id (20 characters in Engine.IO).
	maxOpaqueToken = 64
)

// engineIOPacket is one decoded packet, as the engines see it.
type engineIOPacket struct {
	Namespace string          `json:"namespace,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	Binary    string          `json:"binary,omitempty"`
}

// engineIOView returns the request the engines inspect: r itself, or, for an Engine.IO v4 polling POST, a copy whose
// body is the JSON of its decoded packets. limit is the body limit of the request; the view never exceeds it.
// changed says which of the two came back.
func engineIOView(r Request, method, path string, limit int) (view Request, changed bool) {
	if method != "POST" || len(r.Body) == 0 || len(r.Body) > limit || !engineIOTarget(path) || !engineIOHeaders(r.Headers) {
		return r, false
	}
	body, ok := engineIOJSON(string(r.Body))
	if !ok || len(body) > limit {
		return r, false
	}
	v := r
	v.Body = body
	v.Headers = make([][2]string, len(r.Headers))
	copy(v.Headers, r.Headers)
	for i, h := range v.Headers {
		if strings.EqualFold(h[0], "content-type") {
			v.Headers[i][1] = "application/json"
		}
	}
	return v, true
}

// engineIOTarget: the exact path, and the query of a polling request of an open session: EIO=4, transport=polling
// and an opaque sid, each exactly once. Other parameters are left to the rules, which inspect the query as always.
func engineIOTarget(target string) bool {
	p, q, _ := strings.Cut(target, "?")
	if p != engineIOPath {
		return false
	}
	vs, err := url.ParseQuery(q)
	if err != nil {
		return false
	}
	one := func(k string) string {
		if len(vs[k]) != 1 {
			return ""
		}
		return vs[k][0]
	}
	return one("EIO") == "4" && one("transport") == "polling" && opaqueToken(one("sid"))
}

func opaqueToken(s string) bool {
	if s == "" || len(s) > maxOpaqueToken {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// engineIOHeaders: one Content-Type, text/plain with no parameter but charset=utf-8, and no Content-Encoding.
func engineIOHeaders(hs [][2]string) bool {
	n := 0
	for _, h := range hs {
		switch strings.ToLower(h[0]) {
		case "content-encoding":
			return false
		case "content-type":
			n++
			mt, params, err := mime.ParseMediaType(h[1])
			if err != nil || mt != "text/plain" || len(params) > 1 ||
				len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
				return false
			}
		}
	}
	return n == 1
}

// engineIOJSON decodes a polling payload. ok is false for anything outside the grammar of the protocol.
func engineIOJSON(payload string) ([]byte, bool) {
	raw := strings.SplitN(payload, engineIOSeparator, maxEngineIOPackets+1)
	if len(raw) > maxEngineIOPackets {
		return nil, false
	}
	packets := make([]engineIOPacket, 0, len(raw))
	for _, s := range raw {
		p, ok := engineIODecode(s)
		if !ok {
			return nil, false
		}
		packets = append(packets, p)
	}
	// Without HTML escaping, so a rule that reads the body as text sees the characters the client sent.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(packets) != nil {
		return nil, false
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), true
}

func engineIODecode(s string) (engineIOPacket, bool) {
	if s == "" {
		return engineIOPacket{}, false
	}
	switch s[0] {
	case 'b': // binary message, base64
		return engineIOBinary(s[1:])
	case '1', '2', '3', '5', '6': // close, ping, pong, upgrade, noop: no content over polling
		return engineIOPacket{}, len(s) == 1
	case '4':
		return socketIODecode(s[1:])
	}
	return engineIOPacket{}, false // 0 (open) only comes from the server
}

// engineIOBinary: strict base64 (the backend's decoder is lenient, so anything it would repair is refused here), and
// only content that is text for the rules: a control byte or invalid UTF-8 cannot be inspected, so it is refused.
func engineIOBinary(s string) (engineIOPacket, bool) {
	if strings.ContainsAny(s, "\r\n") { // Go's decoder skips them
		return engineIOPacket{}, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || !utf8.Valid(b) || hasRaw(string(b), textControl) {
		return engineIOPacket{}, false
	}
	return engineIOPacket{Binary: string(b)}, true
}

// socketIODecode reads a socket.io packet: type, "<attachments>-" on binary types, "/<namespace>,", "<ack id>", JSON.
func socketIODecode(s string) (engineIOPacket, bool) {
	if s == "" || s[0] < '0' || s[0] > '6' {
		return engineIOPacket{}, false
	}
	binary := s[0] == '5' || s[0] == '6'
	s = s[1:]
	if binary {
		n := leadingDigits(s)
		if n == 0 || n > 3 || n == len(s) || s[n] != '-' {
			return engineIOPacket{}, false
		}
		s = s[n+1:]
	}
	var p engineIOPacket
	if strings.HasPrefix(s, "/") {
		ns, rest, _ := strings.Cut(s, ",")
		if len(ns) > 256 || !utf8.ValidString(ns) || hasRaw(ns, strictControl) {
			return engineIOPacket{}, false
		}
		p.Namespace, s = ns, rest
	}
	n := leadingDigits(s)
	if n > 18 {
		return engineIOPacket{}, false
	}
	if s = s[n:]; s == "" {
		return p, true
	}
	if _, err := jsonstrict.ParseValue(s); err != nil || hasJSONEscape([]byte(s)) {
		return engineIOPacket{}, false
	}
	p.Data = json.RawMessage(s)
	return p, true
}

func leadingDigits(s string) int {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}
