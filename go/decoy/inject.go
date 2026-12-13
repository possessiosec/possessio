// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/net/html"
)

// Limits bound the tokenizer (BK-Y13).
type Limits struct {
	MaxBytes int // decoded document size; default 2 MiB
	MaxDepth int // element nesting; default 512
}

const (
	DefaultMaxBytes = 2 << 20
	DefaultMaxDepth = 512
)

func (l Limits) withDefaults() Limits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultMaxBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultMaxDepth
	}
	return l
}

// Passthrough reasons (insert.passthrough, BK-Y13, BK-Y70).
const (
	ReasonTooLarge     = "too-large"
	ReasonTooDeep      = "too-deep"
	ReasonTokenizer    = "tokenizer"
	ReasonEncoding     = "encoding"
	ReasonNoBody       = "no-body"
	ReasonNothing      = "nothing-to-insert"
	ReasonCharset      = "charset"
	ReasonFrameset     = "frameset"
	ReasonInconsistent = "inconsistent"
)

// Injected is the result of one insertion. When Reason is not empty nothing was inserted and Body is the original.
type Injected struct {
	Body     []byte
	Inserted []Kind
	Reason   string
	Fields   []string // field names seen in the document's forms
}

type insertion struct {
	at   int
	text string
	kind Kind
}

var voidElements = map[string]bool{"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true,
	"img": true, "input": true, "link": true, "meta": true, "param": true, "source": true, "track": true, "wbr": true}

// Inject appends the plan's decoys to an HTML document. It only appends (BK-Y11): the original bytes come out in the
// same order, untouched, with the decoys between them; on any doubt it returns the original (BK-Y13).
func Inject(doc []byte, p Plan, lim Limits) (out Injected) {
	lim = lim.withDefaults()
	defer func() {
		if recover() != nil {
			out = Injected{Body: doc, Reason: ReasonTokenizer}
		}
	}()
	pass := func(reason string) Injected { return Injected{Body: doc, Reason: reason, Fields: out.Fields} }
	if len(doc) > lim.MaxBytes {
		return pass(ReasonTooLarge)
	}
	if bytes.HasPrefix(doc, []byte{0xfe, 0xff}) || bytes.HasPrefix(doc, []byte{0xff, 0xfe}) ||
		bytes.IndexByte(doc[:min(len(doc), 1024)], 0) >= 0 {
		return pass(ReasonCharset) // UTF-16 or binary: ASCII decoys would corrupt it
	}
	z := html.NewTokenizer(bytes.NewReader(doc))
	z.SetMaxBuf(lim.MaxBytes + 1)
	var (
		off, depth, template int
		bodyOpen, bodyClose  = -1, -1
		formAt               = -1
		names                = map[string]bool{}
	)
	var nbuf [16]byte
	for {
		tt := z.Next()
		rawb := z.Raw()
		raw := len(rawb)
		if tt == html.ErrorToken {
			if !errors.Is(z.Err(), io.EOF) {
				return pass(ReasonTokenizer)
			}
			break
		}
		start := off
		off += raw
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			nb := tagName(rawb, nbuf[:])
			var attrs map[string]string
			switch string(nb) {
			case "form", "input", "select", "textarea", "button":
				if _, more := z.TagName(); more {
					attrs = attrsOf(z, more)
				}
			}
			if tt == html.StartTagToken && !voidElements[string(nb)] {
				depth++
				if depth > lim.MaxDepth {
					return pass(ReasonTooDeep)
				}
			}
			switch string(nb) {
			case "frameset":
				return pass(ReasonFrameset)
			case "template":
				if tt == html.StartTagToken {
					template++
				}
			case "body":
				if bodyOpen < 0 && template == 0 {
					bodyOpen = off
				}
			case "form":
				if formAt < 0 && template == 0 && bodyOpen >= 0 && postURLEncoded(attrs) {
					formAt = off
				}
			case "input", "select", "textarea", "button":
				if n := attrs["name"]; n != "" {
					names[strings.ToLower(n)] = true
				}
			}
		case html.EndTagToken:
			nb := tagName(rawb, nbuf[:])
			if !voidElements[string(nb)] && depth > 0 {
				depth--
			}
			switch string(nb) {
			case "template":
				if template > 0 {
					template--
				}
			case "body":
				if bodyClose < 0 && template == 0 && bodyOpen >= 0 {
					bodyClose = start
				}
			}
		}
	}
	for n := range names {
		out.Fields = append(out.Fields, n)
	}
	if off != len(doc) {
		return pass(ReasonInconsistent) // the tokenizer did not account for every byte
	}
	if bodyOpen < 0 || bodyClose < 0 || bodyClose < bodyOpen {
		return pass(ReasonNoBody)
	}
	var ins []insertion
	if p.CommentPath != "" {
		ins = append(ins, insertion{bodyOpen, "<!-- " + fmt.Sprintf(commentStyles[p.CommentStyle%len(commentStyles)], p.CommentPath) + " -->", KindComment})
	}
	if formAt >= 0 && formAt <= bodyClose && p.Field != "" && !names[p.Field] {
		ins = append(ins, insertion{formAt, `<input type="hidden" name="` + p.Field + `" value="` + p.FieldValue + `">`, KindField})
	}
	if p.LinkPath != "" {
		ins = append(ins, insertion{bodyClose, `<a href="` + p.LinkPath + `" hidden aria-hidden="true" tabindex="-1" rel="nofollow noopener">` + p.LinkText + `</a>`, KindLink})
	}
	if p.Credential != "" {
		ins = append(ins, insertion{bodyClose, "<!-- " + p.CredTag + ": " + p.Credential + " -->", KindCredential})
	}
	if len(ins) == 0 {
		return pass(ReasonNothing)
	}
	var b bytes.Buffer
	b.Grow(len(doc) + 512)
	last := 0
	for _, x := range ins { // offsets are non-decreasing in this order
		b.Write(doc[last:x.at])
		b.WriteString(x.text)
		last = x.at
		out.Inserted = append(out.Inserted, x.kind)
	}
	b.Write(doc[last:])
	out.Body = b.Bytes()
	return out
}

func attrsOf(z *html.Tokenizer, more bool) map[string]string {
	attrs := map[string]string{}
	for more {
		var k, v []byte
		k, v, more = z.TagAttr()
		if _, dup := attrs[string(k)]; !dup {
			attrs[string(k)] = string(v)
		}
	}
	return attrs
}

// postURLEncoded: a form whose submission is a URL-encoded POST, the only body the engine strips a field from.
func postURLEncoded(a map[string]string) bool {
	if !strings.EqualFold(strings.TrimSpace(a["method"]), "post") {
		return false
	}
	e := strings.ToLower(strings.TrimSpace(a["enctype"]))
	return e == "" || e == "application/x-www-form-urlencoded"
}

// tagName is the lower-cased name of the tag in raw ("<name ...>" or "</name>"), written into buf without
// allocating; a name longer than buf is returned as "?" (no tag the engine cares about is that long).
func tagName(raw, buf []byte) []byte {
	i := 1
	if i < len(raw) && raw[i] == '/' {
		i++
	}
	n := 0
	for ; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '/' || c == '>' {
			break
		}
		if n == len(buf) {
			return []byte("?")
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[n] = c
		n++
	}
	return buf[:n]
}
