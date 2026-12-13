// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"mime"
	"strings"
)

// RuleControlByte is the fixed refusal of a control byte in the request (BK-WAF67, ST-769): NUL and the other C0
// controls and DEL, raw or percent-encoded (also doubly encoded, %25 chains, and IIS's %uXXXX). It is refused with
// 400 in every mode, before the CRS engine and whatever monitor says: no legitimate request carries these bytes
// where it is refused, and a backend that cuts a string at the NUL but keeps its length leaks memory
// (nginx CVE-2026-141133: root or alias built from a variable, $document_root sent back to the client).
//
// Where it looks, and what it lets through:
//   - path and header names: every control, TAB, CR and LF included;
//   - query, header values and a form or JSON body: every control except TAB, LF and CR, which a textarea sends
//     (a GET form, the Referer that carries its URL, a POST form). A raw TAB is the only control a header value
//     may carry; Envoy refuses raw CR, LF and NUL itself;
//   - a body only when Content-Type is application/x-www-form-urlencoded or JSON; never multipart or any other
//     binary upload.
//
// The edge refuses the same bytes in :path with a route of its own (go/l7 ControlBytePathRegex), so the path and the
// query are covered with the WAF filter removed from the listener too, except a control byte whose % and digits are
// themselves encoded (%25%30%30), which only this check decodes; headers and body need this check.
const RuleControlByte = 18060

// decodeRounds is how many times a value is percent-decoded, as the platform rules do with t:urlDecodeUni (×3).
const decodeRounds = 3

// controlRefusal says whether r carries a control byte where it is refused, and logs the refusal (no values).
func (in *Inspector) controlRefusal(r Request) (Verdict, bool) {
	if !hasControlByte(r) {
		return Verdict{}, false
	}
	var path, rid string
	for _, h := range r.Headers {
		switch h[0] {
		case ":path":
			path = h[1]
		case "x-request-id":
			rid = h[1]
		}
	}
	if !requestID.MatchString(rid) {
		rid = "-"
	}
	in.log.Printf("%s", logLine(RuleControlByte, "critical", true, rid, path))
	return Verdict{Block: true, WouldBlock: true, Status: 400, Rule: RuleControlByte}, true
}

func hasControlByte(r Request) bool {
	var ctype string
	for _, h := range r.Headers {
		name, value := h[0], h[1]
		if hasRaw(name, strictControl) {
			return true
		}
		switch strings.ToLower(name) {
		case ":path":
			p, q, _ := strings.Cut(value, "?")
			if hasRaw(p, strictControl) || hasEncoded(p, strictControl) ||
				hasRaw(q, textControl) || hasEncoded(q, textControl) {
				return true
			}
			continue
		case "content-type":
			ctype = value
		}
		if hasRaw(value, valueControl) || hasEncoded(value, textControl) {
			return true
		}
	}
	if len(r.Body) == 0 {
		return false
	}
	switch bodyKind(ctype) {
	case bodyForm:
		return hasRaw(string(r.Body), textControl) || hasEncoded(string(r.Body), textControl)
	case bodyJSON:
		return hasRaw(string(r.Body), textControl) || hasJSONEscape(r.Body)
	}
	return false
}

// strictControl: every C0 control and DEL. textControl: the same without TAB, LF and CR. valueControl: the same
// without TAB only (the one control RFC 9110 allows in a field value).
func strictControl(b byte) bool { return b < 0x20 || b == 0x7f }
func textControl(b byte) bool   { return strictControl(b) && b != '\t' && b != '\n' && b != '\r' }
func valueControl(b byte) bool  { return strictControl(b) && b != '\t' }

func hasRaw(s string, bad func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if bad(s[i]) {
			return true
		}
	}
	return false
}

// hasEncoded decodes s up to decodeRounds times and looks for a refused byte after each round.
func hasEncoded(s string, bad func(byte) bool) bool {
	for range decodeRounds {
		if !strings.Contains(s, "%") {
			return false
		}
		d := percentDecode(s)
		if d == s {
			return false
		}
		if hasRaw(d, bad) {
			return true
		}
		s = d
	}
	return false
}

// percentDecode decodes %XX and %uXXXX; anything else, an invalid escape included, is kept as it is. A %uXXXX above
// 0x7f is written as UTF-8 (it is never a control).
func percentDecode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		if i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]) {
			hi, lo := unhex(s[i+2])<<4|unhex(s[i+3]), unhex(s[i+4])<<4|unhex(s[i+5])
			if hi == 0 && lo < 0x80 {
				b.WriteByte(lo)
			} else {
				b.WriteRune(rune(hi)<<8 | rune(lo))
			}
			i += 5
			continue
		}
		b.WriteByte('%')
	}
	return b.String()
}

// hasJSONEscape looks for \u00XX naming a refused control (textControl) in a JSON body. An escaped backslash before
// the u (\\u0000) is text, not an escape.
func hasJSONEscape(body []byte) bool {
	for i := 0; i+5 < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		if body[i+1] == '\\' {
			i++
			continue
		}
		if body[i+1] != 'u' || !isHex(body[i+2]) || !isHex(body[i+3]) || !isHex(body[i+4]) || !isHex(body[i+5]) {
			continue
		}
		v := uint16(unhex(body[i+2]))<<12 | uint16(unhex(body[i+3]))<<8 | uint16(unhex(body[i+4]))<<4 | uint16(unhex(body[i+5]))
		if v < 0x80 && textControl(byte(v)) {
			return true
		}
		i += 5
	}
	return false
}

type kind int

const (
	bodyOther kind = iota
	bodyForm
	bodyJSON
)

// bodyKind reads the media type the way the backend will. A Content-Type that does not parse is cut at the first
// ";": a malformed parameter must not turn the check off.
func bodyKind(ctype string) kind {
	mt, _, err := mime.ParseMediaType(ctype)
	if err != nil {
		mt, _, _ = strings.Cut(ctype, ";")
		mt = strings.ToLower(strings.TrimSpace(mt))
	}
	switch {
	case mt == "application/x-www-form-urlencoded":
		return bodyForm
	case mt == "application/json", mt == "text/json", strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"):
		return bodyJSON
	}
	return bodyOther
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
