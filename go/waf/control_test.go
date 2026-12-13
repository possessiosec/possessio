// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"context"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// controlAttacks são pedidos com byte de controle onde ele é recusado (BK-WAF67, ST-769). Os quatro primeiros são a
// forma da CVE-2026-141133 do nginx: NUL no caminho que o root/alias monta a partir de uma variável.
func controlAttacks() map[string]Request {
	return map[string]Request{
		"path %00":                 get("/static/a%00b"),
		"path %2500":               get("/static/a%2500b"),
		"path %252500":             get("/static/a%252500b"),
		"path %u0000":              get("/static/a%u0000b"),
		"path %U0000":              get("/static/a%U0000b"),
		"path %25%30%30":           get("/static/a%25%30%30b"),
		"path %01":                 get("/static/a%01b"),
		"path %1f":                 get("/static/a%1fb"),
		"path %7F":                 get("/static/a%7Fb"),
		"path %0a":                 get("/static/a%0ab"),
		"path %0d%0a":              get("/static/a%0d%0aSet-Cookie:x"),
		"path %09":                 get("/static/a%09b"),
		"path raw NUL":             get("/static/a\x00b"),
		"path raw TAB":             get("/static/a\tb"),
		"query %00":                get("/search?q=a%00b"),
		"query %2500":              get("/search?q=a%2500b"),
		"query %u0000":             get("/search?q=a%u0000"),
		"query %1b":                get("/search?q=%1b[31m"),
		"query %7f":                get("/search?q=%7f"),
		"query raw 0x01":           get("/search?q=a\x01b"),
		"header value %00":         get("/v1/a", [2]string{"x-file", "a%00.php"}),
		"header value %2500":       get("/v1/a", [2]string{"cookie", "s=a%2500b"}),
		"header value %u0000":      get("/v1/a", [2]string{"referer", "https://example.com/a%u0000"}),
		"header value raw 0x01":    get("/v1/a", [2]string{"x-file", "a\x01b"}),
		"header value raw NUL":     get("/v1/a", [2]string{"x-file", "a\x00b"}),
		"header value raw LF":      get("/v1/a", [2]string{"x-file", "a\nb"}),
		"header value raw DEL":     get("/v1/a", [2]string{"x-file", "a\x7fb"}),
		"header name raw 0x01":     get("/v1/a", [2]string{"x-\x01file", "a"}),
		"authority raw NUL":        {Headers: [][2]string{{":method", "GET"}, {":path", "/"}, {":authority", "a\x00.example.com"}}},
		"form body %00":            post("/login", "application/x-www-form-urlencoded", "user=admin%00&pass=x"),
		"form body %2500":          post("/login", "application/x-www-form-urlencoded", "user=admin%2500"),
		"form body raw NUL":        post("/login", "application/x-www-form-urlencoded", "user=admin\x00"),
		"form body, charset":       post("/login", "application/x-www-form-urlencoded; charset=UTF-8", "user=a%00"),
		"form body, bad parameter": post("/login", "application/x-www-form-urlencoded;;=", "user=a%00"),
		"json body \\u0000":        post("/v1/files", "application/json", `{"name":"a\u0000.php"}`),
		"json body \\u001B":        post("/v1/files", "application/json", `{"name":"\u001B[31m"}`),
		"json body \\u007f":        post("/v1/files", "application/json", `{"name":"a\u007f"}`),
		"json body raw NUL":        post("/v1/files", "application/json", "{\"name\":\"a\x00\"}"),
		"problem+json body":        post("/v1/files", "application/problem+json", `{"name":"a\u0000"}`),
	}
}

// Recusado com 400 em monitor e em enforce: a recusa não depende do modo.
func TestControlByteRefusedInEveryMode(t *testing.T) {
	for _, m := range []Mode{ModeMonitor, ModeEnforce} {
		in, sink := newInspector(t, m)
		for name, r := range controlAttacks() {
			sink.lines = nil
			v := in.Inspect(r)
			if !v.Block || v.Status != 400 || v.Rule != RuleControlByte {
				t.Errorf("%s, %s: got %+v, want a 400 from rule %d", m, name, v, RuleControlByte)
			}
			if len(sink.lines) != 1 || !strings.Contains(sink.lines[0], "rule=18060 ") || !strings.Contains(sink.lines[0], "disruptive=true") {
				t.Errorf("%s, %s: want one disruptive line of rule 18060, got %q", m, name, sink.lines)
			}
		}
	}
}

// Nada do valor vai ao log: nem a query, nem o cabeçalho, nem o corpo, nem o byte cru (BK-WAF22).
func TestControlByteLogCarriesNoValues(t *testing.T) {
	in, sink := newInspector(t, ModeMonitor)
	for _, r := range []Request{
		get("/search?q=segredo%00"),
		get("/v1/a", [2]string{"cookie", "s=segredo%00"}),
		post("/login", "application/x-www-form-urlencoded", "pass=segredo%00"),
		get("/static/a\x00b"),
	} {
		in.Inspect(r)
	}
	all := sink.all()
	if strings.Contains(all, "segredo") || strings.ContainsRune(all, 0) {
		t.Fatalf("the log carries a request value: %q", all)
	}
}

// Tráfego comum passa: quebras de linha de textarea em query, Referer e formulário; TAB num valor de cabeçalho;
// escapes JSON comuns; corpo binário de upload com NUL; percentuais que não são controle. Em monitor, para olhar só a
// recusa fixa (o CRS em enforce tem as regras dele para alguns destes).
func TestControlByteKeepsOrdinaryTraffic(t *testing.T) {
	in, _ := newInspector(t, ModeMonitor)
	for name, r := range map[string]Request{
		"plain get":               get("/v1/accounts/1?page=2&sort=asc"),
		"query with %0D%0A":       get("/contact?msg=line%201%0D%0Aline%202"),
		"query with %09":          get("/search?q=a%09b"),
		"literal percent":         get("/promo?off=10%25"),
		"utf-8 path":              get("/produtos/a%C3%A7%C3%BAcar"),
		"%u above ascii":          get("/search?q=%u00e9"),
		"referer with %0A":        get("/v1/a", [2]string{"referer", "https://example.com/contact?msg=a%0Ab"}),
		"header value TAB":        get("/v1/a", [2]string{"x-note", "a\tb"}),
		"form with CRLF":          post("/contact", "application/x-www-form-urlencoded", "msg=line+1%0D%0Aline+2&ok=1"),
		"json newline escape":     post("/v1/notes", "application/json", "{\"text\":\"a\\nb\\u000a\\u0009c\"}"),
		"json escaped backslash":  post("/v1/notes", "application/json", `{"path":"C:\\u0000dir"}`),
		"json pretty printed":     post("/v1/notes", "application/json", "{\n\t\"a\": 1\r\n}"),
		"multipart with NUL":      post("/upload", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\x02\r\n--x--\r\n"),
		"octet-stream with NUL":   post("/upload", "application/octet-stream", "\x00\x01\x7f"),
		"form, no control":        post("/login", "application/x-www-form-urlencoded", "user=ana&pass=a%26b"),
		"json, no control":        post("/v1/transfers", "application/json", `{"amount":"10.00","to":"12345"}`),
		"three-round plain value": get("/search?q=%252541"),
	} {
		if v := in.Inspect(r); v.Rule == RuleControlByte || v.Block {
			t.Errorf("%s refused: %+v", name, v)
		}
	}
}

// Pelo ext_proc, em monitor: o cabeçalho com NUL codificado recebe a resposta imediata 400 ainda na fase de
// cabeçalhos; o corpo de formulário com NUL, na fase de corpo.
func TestExtProcRefusesControlByteInMonitor(t *testing.T) {
	in, _ := newInspector(t, ModeMonitor)
	c := client(t, NewExtProc(in))
	st, err := c.Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: hdrs("GET", "/static/a%00b"), EndOfStream: true}}})
	r, err := st.Recv()
	if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 400 {
		t.Fatalf("NUL in the path must get an immediate 400 in monitor: %v %v", r, err)
	}
	st2, _ := c.Process(context.Background())
	h := hdrs("POST", "/login")
	h.Headers[4] = &corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/x-www-form-urlencoded")}
	_ = st2.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{Headers: h}}})
	if r, err := st2.Recv(); err != nil || r.GetRequestHeaders() == nil {
		t.Fatalf("headers of a request with body continue: %v %v", r, err)
	}
	_ = st2.Send(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte("user=admin%00"), EndOfStream: true}}})
	r, err = st2.Recv()
	if err != nil || r.GetImmediateResponse().GetStatus().GetCode() != 400 {
		t.Fatalf("NUL in a form body must be refused in monitor: %v %v", r, err)
	}
}
