// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"fmt"
	"strings"
	"testing"
)

// phpOpen is assembled at run time: the scanner in CI reads a PHP opening tag in a test file as a web shell.
var phpOpen = "<" + "?php system('id'); ?" + ">"

func formArgs(n int, last string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "a%d=1&", i)
	}
	return b.String() + "x=" + last
}

const boundary = "----possessio-test"

func multipartBody(parts, headersPerPart int, firstName string) string {
	var b strings.Builder
	for i := 0; i < parts; i++ {
		name := fmt.Sprintf("p%d", i)
		if i == 0 && firstName != "" {
			name = firstName
		}
		fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n", boundary, name)
		for h := 0; h < headersPerPart; h++ {
			fmt.Fprintf(&b, "X-H%d: v\r\n", h)
		}
		b.WriteString("\r\n1\r\n")
	}
	return b.String() + "--" + boundary + "--\r\n"
}

func multipartPost(body string, withLength bool) Request {
	r := post("/v1/upload", "multipart/form-data; boundary="+boundary, body)
	if withLength {
		r.Headers = append(r.Headers, [2]string{"content-length", fmt.Sprint(len(body))})
	}
	return r
}

// A payload after the thousandth argument is dropped by the engine without inspection. Before BK-WAF43 it reached
// the backend in enforce while the same payload as the first argument was refused (ST-740).
func TestPayloadAfterTheArgumentLimitIsRefused(t *testing.T) {
	enforce, _ := newInspector(t, ModeEnforce)
	monitor, _ := newInspector(t, ModeMonitor)
	hidden := post("/v1/form", "application/x-www-form-urlencoded", formArgs(1000, phpOpen))
	if v := enforce.Inspect(hidden); !v.Block {
		t.Fatalf("payload in argument 1001 passed enforce: %+v", v)
	}
	if v := monitor.Inspect(hidden); v.Block || !v.WouldBlock {
		t.Fatalf("monitor must only report it: %+v", v)
	}
	if v := enforce.Inspect(post("/v1/form", "application/x-www-form-urlencoded", "x="+phpOpen)); !v.Block {
		t.Fatalf("control: payload in argument 1 must be refused too: %+v", v)
	}
}

func TestArgumentCountIsBoundedAndNormalFormsPass(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	if v := in.Inspect(post("/v1/form", "application/x-www-form-urlencoded", formArgs(300, "1"))); !v.Block {
		t.Fatalf("301 arguments passed: %+v", v)
	}
	if v := in.Inspect(post("/v1/form", "application/x-www-form-urlencoded", formArgs(200, "1"))); v.Block {
		t.Fatalf("201 arguments refused: %+v", v)
	}
	query := "/v1/search?" + formArgs(1000, "1")
	if v := in.Inspect(get(query)); !v.Block {
		t.Fatalf("1001 query arguments passed: %+v", v)
	}
}

// BK-WAF44 to BK-WAF46 (ST-741): the shapes that broke PHP's multipart parser before the application ran.
func TestDeeplyNestedFieldNameIsRefused(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	deep := "a" + strings.Repeat("[b]", maxNesting+1)
	if v := in.Inspect(post("/v1/form", "application/x-www-form-urlencoded", deep+"=1")); !v.Block || v.Rule != RuleDeepNesting {
		t.Fatalf("nesting %d passed: %+v", maxNesting+1, v)
	}
	ok := "a" + strings.Repeat("[b]", maxNesting)
	if v := in.Inspect(post("/v1/form", "application/x-www-form-urlencoded", ok+"=1")); v.Block {
		t.Fatalf("nesting %d refused: %+v", maxNesting, v)
	}
	if v := in.Inspect(post("/v1/form", "application/x-www-form-urlencoded", "user[address][city]=x")); v.Block {
		t.Fatalf("ordinary nested name refused: %+v", v)
	}
}

func TestMultipartNeedsContentLength(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	body := multipartBody(3, 0, "")
	if v := in.Inspect(multipartPost(body, false)); !v.Block || v.Status != 411 || v.Rule != RuleMultipartNoLength {
		t.Fatalf("multipart without Content-Length passed: %+v", v)
	}
	if v := in.Inspect(multipartPost(body, true)); v.Block {
		t.Fatalf("multipart with Content-Length refused: %+v", v)
	}
	if v := in.Inspect(post("/v1/form", "application/json", `{"a":1}`)); v.Block {
		t.Fatalf("JSON without Content-Length refused: %+v", v)
	}
}

func TestManyPartHeadersAreRefused(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	// 100 parts with 8 extra headers each: 900 part headers, below the argument bound.
	if v := in.Inspect(multipartPost(multipartBody(100, 8, ""), true)); !v.Block {
		t.Fatalf("900 part headers passed: %+v", v)
	}
	if v := in.Inspect(multipartPost(multipartBody(100, 1, ""), true)); v.Block {
		t.Fatalf("100 parts with two headers each refused: %+v", v)
	}
}

func TestLocalRefusalsAreLoggedAsDisruptiveInMonitor(t *testing.T) {
	in, sink := newInspector(t, ModeMonitor)
	if v := in.Inspect(multipartPost(multipartBody(2, 0, ""), false)); v.Block || !v.WouldBlock {
		t.Fatalf("monitor: %+v", v)
	}
	var seen bool
	for _, l := range sink.lines {
		if m, ok := ParseWAFLine(l); ok && m.Rule == RuleMultipartNoLength && m.Blocking() {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("readiness must count the local refusal:\n%s", sink.all())
	}
	if strings.Contains(sink.all(), boundary) {
		t.Fatalf("log carries request values:\n%s", sink.all())
	}
}
