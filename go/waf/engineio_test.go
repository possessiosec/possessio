// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"encoding/base64"
	"strings"
	"testing"
)

const pollingPath = "/socket.io/?EIO=4&transport=polling&t=PkB3x9a&sid=Yq3vT_0fZr-1aBcDAAAC"

func polling(body string) Request { return post(pollingPath, "text/plain;charset=UTF-8", body) }

func attachment(s string) string { return "b" + base64.StdEncoding.EncodeToString([]byte(s)) }

// BK-WAF70: what a socket.io client sends over long polling passes in enforce. Before, rule 920420 refused every one
// of these, and the edge jail then banned the client.
func TestEngineIOPollingPasses(t *testing.T) {
	in, log := newInspector(t, ModeEnforce)
	for name, body := range map[string]string{
		"connect":            "40",
		"connect with auth":  `40{"session":"abc"}`,
		"namespace":          "40/chat,",
		"pong":               "3",
		"close":              "41\x1e1",
		"event":              `42["message",{"text":"see you at 10"}]`,
		"event with ack":     `42/chat,12["message","hello"]`,
		"several packets":    "3\x1e42[\"a\",1]\x1e42[\"b\",2]",
		"text as attachment": "451-[\"note\",{\"_placeholder\":true,\"num\":0}]\x1e" + attachment("hello world"),
	} {
		if v := in.Inspect(polling(body)); v.Block || v.WouldBlock {
			t.Errorf("%s: refused %+v\n%s", name, v, log.all())
		}
	}
}

// BK-WAF71: the content is inspected, wherever the packet carries it. The same bodies with 920420 merely removed
// would pass, because no body processor reads text/plain.
func TestEngineIOPollingAttackIsRefused(t *testing.T) {
	const xss = `<iframe src=\"javascript:alert(1)\">`
	const sqli = `1' UNION SELECT username,password FROM users--`
	for name, body := range map[string]string{
		"XSS in an event":               `42["message","` + xss + `"]`,
		"XSS with JSON escapes":         `42["message","\u003cscript\u003ealert(1)\u003c/script\u003e"]`,
		"SQLi in a field":               `42["search",{"q":"` + sqli + `"}]`,
		"SQLi in the second packet":     "3\x1e42[\"search\",\"" + sqli + `"]`,
		"SQLi in a middle packet":       "42[\"a\",1]\x1e42[\"search\",\"" + sqli + "\"]\x1e42[\"b\",2]",
		"XSS in a middle attachment":    "452-[\"m\",1]\x1e" + attachment("<script>alert(1)</script>") + "\x1e" + attachment("hello"),
		"XSS in a base64 attachment":    "451-[\"m\",{\"_placeholder\":true,\"num\":0}]\x1e" + attachment("<script>alert(1)</script>"),
		"XSS in a lone attachment":      attachment("<script>alert(1)</script>"),
		"XSS in the namespace":          "40/<script>alert(1)</script>,",
		"SQLi in the connection's auth": `40{"token":"` + sqli + `"}`,
	} {
		in, log := newInspector(t, ModeEnforce)
		v := in.Inspect(polling(body))
		if !v.Block {
			t.Errorf("%s: passed", name)
		}
		if strings.Contains(log.all(), "rule=920420") {
			t.Errorf("%s: refused by the content type, not by its content", name)
		}
		mon, _ := newInspector(t, ModeMonitor)
		if v := mon.Inspect(polling(body)); v.Block || !v.WouldBlock {
			t.Errorf("%s: monitor must only report it: %+v", name, v)
		}
	}
}

// BK-WAF70: the exception is one content type, one method, one route and one protocol; the rest keeps rule 920420.
func TestEngineIOExceptionIsNarrow(t *testing.T) {
	const body = `42["message","hello"]`
	const ct = "text/plain;charset=UTF-8"
	put := polling(body)
	put.Headers[0][1] = "PUT"
	encoded := polling(body)
	encoded.Headers = append(encoded.Headers, [2]string{"content-encoding", "gzip"})
	twice := polling(body)
	twice.Headers = append(twice.Headers, [2]string{"content-type", ct})
	for name, r := range map[string]Request{
		"another route":           post("/api/notes?EIO=4&transport=polling&sid=abc", ct, body),
		"a longer path":           post(strings.Replace(pollingPath, "/socket.io/", "/socket.io/x", 1), ct, body),
		"no trailing slash":       post(strings.Replace(pollingPath, "/socket.io/", "/socket.io", 1), ct, body),
		"another method":          put,
		"no session":              post("/socket.io/?EIO=4&transport=polling", ct, body),
		"two sessions":            post(pollingPath+"&sid=other", ct, body),
		"session not opaque":      post("/socket.io/?EIO=4&transport=polling&sid=a.b", ct, body),
		"another version":         post(strings.Replace(pollingPath, "EIO=4", "EIO=3", 1), ct, body),
		"another transport":       post(strings.Replace(pollingPath, "polling", "websocket", 1), ct, body),
		"another charset":         post(pollingPath, "text/plain;charset=utf-7", body),
		"another parameter":       post(pollingPath, "text/plain;charset=UTF-8;x=1", body),
		"another text type":       post(pollingPath, "text/csv", body),
		"content encoding":        encoded,
		"two content types":       twice,
		"not Engine.IO":           polling("hello"),
		"text after a ping":       polling("2<script>"),
		"broken JSON":             polling(`42["message"`),
		"duplicate JSON key":      polling(`42["m",{"a":1,"a":2}]`),
		"text after the JSON":     polling(body + "x"),
		"lenient base64":          polling("b" + strings.TrimRight(base64.StdEncoding.EncodeToString([]byte("a")), "=")),
		"base64 line break":       polling("bYWJj\nYWJj"),
		"binary attachment":       polling(attachment("\x00\x01\x02")),
		"escaped control":         polling(`42["m","\u0000"]`),
		"empty packet":            polling("3\x1e"),
		"nested too deep":         polling(`42["m",` + strings.Repeat("[", 64) + strings.Repeat("]", 64) + `]`),
		"attack, broken JSON":     polling(`42["m","<script>alert(1)</script>"`),
		"attack, broken base64":   polling("bPHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg="),
		"one bad packet of three": polling("3\x1ehello\x1e3"),
		"too many packets":        polling(strings.Repeat("3\x1e", maxEngineIOPackets) + "3"),
		"packet of the server":    polling(`0{"sid":"x"}`),
	} {
		in, _ := newInspector(t, ModeEnforce)
		if v := in.Inspect(r); !v.Block {
			t.Errorf("%s: passed", name)
		}
	}
}

// The request handed on is not touched, and the view never grows above the body limit.
func TestEngineIOViewLeavesTheRequestAlone(t *testing.T) {
	r := polling(`42["message","hello"]`)
	v, changed := engineIOView(r, "POST", pollingPath, 64<<10)
	if !changed || string(v.Body) == string(r.Body) || string(r.Body) != `42["message","hello"]` {
		t.Fatalf("view %q, request %q", v.Body, r.Body)
	}
	for _, h := range r.Headers {
		if h[0] == "content-type" && h[1] != "text/plain;charset=UTF-8" {
			t.Fatalf("the request's own content type changed: %q", h[1])
		}
	}
	if w, changed := engineIOView(r, "POST", pollingPath, len(r.Body)); changed || string(w.Body) != string(r.Body) {
		t.Fatalf("a view above the limit was used: %q", w.Body)
	}
}

// BK-UL05: a polling body above the limit is still refused as too large.
func TestEngineIOBodyAboveTheLimit(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	if v := in.Inspect(polling(`42["m","` + strings.Repeat("a", 64<<10) + `"]`)); !v.Block || v.Status != 413 {
		t.Fatalf("got %+v, want 413", v)
	}
}
