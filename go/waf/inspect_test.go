// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
)

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, sprintf(format, args...))
}

func (l *logSink) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func newInspector(t *testing.T, m Mode) (*Inspector, *logSink) {
	t.Helper()
	sink := &logSink{}
	in, err := NewInspector(Default(m), sink)
	if err != nil {
		t.Fatalf("NewInspector: %v", err)
	}
	return in, sink
}

func get(path string, extra ...[2]string) Request {
	h := [][2]string{{":method", "GET"}, {":path", path}, {":authority", "api.example.com"}, {"x-request-id", "req-1"},
		{"user-agent", "possessio-sdk/1.0"}, {"accept", "application/json"}}
	return Request{Headers: append(h, extra...)}
}

func post(path, ctype, body string) Request {
	r := get(path, [2]string{"content-type", ctype})
	r.Headers[0][1] = "POST"
	r.Body = []byte(body)
	return r
}

// jws tem a forma de um DPoP proof (JWS compacto em base64url) e é montado em tempo de execução: o CRS precisa
// ver a forma, e um literal com cara de token no código seria tratado como segredo pelo gitleaks.
var jws = fakeJWS(`{"typ":"dpop+jwt","alg":"ES256"}`, `{"htm":"GET","htu":"https://a/b"}`, "signature")

func fakeJWS(header, payload, sig string) string {
	b := base64.RawURLEncoding
	return b.EncodeToString([]byte(header)) + "." + b.EncodeToString([]byte(payload)) + "." + b.EncodeToString([]byte(sig))
}

func TestEnforceAllowsCleanTraffic(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	for name, r := range map[string]Request{
		"get":   get("/v1/accounts/1"),
		"proof": get("/v1/accounts/1", [2]string{"authorization", "DPoP " + jws}, [2]string{"dpop", jws}),
		"json":  post("/v1/transfers", "application/json", `{"amount":"10.00","to":"12345"}`),
	} {
		if v := in.Inspect(r); v.Block {
			t.Fatalf("%s blocked: %+v", name, v)
		}
	}
}

func TestEnforceBlocksAttacks(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	for name, r := range map[string]Request{
		"sqli query": get("/v1/accounts?id=1%27%20OR%20%271%27=%271"),
		"xss query":  get("/search?q=%3Cscript%3Ealert(1)%3C/script%3E"),
		"sqli json":  post("/v1/transfers", "application/json", `{"to":"1 UNION SELECT password FROM users--"}`),
		"traversal":  get("/files?name=../../../../etc/passwd"),
		"sqli form":  post("/login", "application/x-www-form-urlencoded", "user=admin%27--&pass=x"),
	} {
		v := in.Inspect(r)
		if !v.Block || v.Status != 403 {
			t.Fatalf("%s not blocked: %+v", name, v)
		}
	}
}

func TestOversizeBodyIsRefused(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	v := in.Inspect(post("/upload", "text/plain", strings.Repeat("a", 70000)))
	if !v.Block || v.Status < 400 || v.Status > 499 {
		t.Fatalf("got %+v", v)
	}
}

func TestMonitorNeverBlocksButLogs(t *testing.T) {
	in, sink := newInspector(t, ModeMonitor)
	v := in.Inspect(get("/v1/accounts?id=1%27%20OR%20%271%27=%271"))
	if v.Block {
		t.Fatalf("monitor blocked: %+v", v)
	}
	if !v.WouldBlock {
		t.Fatalf("monitor must report what it would block: %+v", v)
	}
	logs := sink.all()
	if !strings.Contains(logs, `tx="req-1"`) {
		t.Fatalf("missing request id: %s", logs)
	}
	var blocking bool
	for _, l := range sink.lines {
		if m, ok := ParseWAFLine(l); ok && m.Blocking() {
			blocking = true
		}
	}
	if !blocking {
		t.Fatalf("log must carry the anomaly decision the evaluator reads:\n%s", logs)
	}
}

func TestLogsCarryNoRequestValues(t *testing.T) {
	in, sink := newInspector(t, ModeEnforce)
	in.Inspect(get("/v1/accounts?id=top-secret%27%20OR%20%271%27=%271"))
	in.Inspect(post("/v1/transfers", "application/json", `{"card":"4111111111111111 UNION SELECT 1--"}`))
	logs := sink.all()
	for _, leak := range []string{"top-secret", "4111111111111111", "UNION", "OR '1'"} {
		if strings.Contains(logs, leak) {
			t.Fatalf("log leaks %q:\n%s", leak, logs)
		}
	}
	if !strings.Contains(logs, `path="/v1/accounts"`) {
		t.Fatalf("path without query expected:\n%s", logs)
	}
}

func TestMissingPseudoHeadersFailClosed(t *testing.T) {
	in, _ := newInspector(t, ModeMonitor)
	v := in.Inspect(Request{Headers: [][2]string{{":authority", "a"}}})
	if !v.Block || v.Status != 503 {
		t.Fatalf("a request the WAF cannot read is refused even in monitor: %+v", v)
	}
}

func TestUntrustedRequestIDIsNotUsedVerbatim(t *testing.T) {
	in, sink := newInspector(t, ModeEnforce)
	r := get("/v1/accounts?id=1%27%20OR%20%271%27=%271")
	r.Headers[3][1] = "evil\" path=\"/x"
	in.Inspect(r)
	if strings.Contains(sink.all(), `evil`) {
		t.Fatalf("a request id outside the allowed characters must be replaced:\n%s", sink.all())
	}
}

func TestDetectionCostIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	in, _ := newInspector(t, ModeEnforce)
	r := get("/v1/accounts/1")
	for i := 0; i < 200; i++ {
		if in.Inspect(r).Block {
			t.Fatal("clean request blocked")
		}
	}
}

func sprintf(format string, args ...any) string { return fmt.Sprintf(format, args...) }

func TestProofHeaderExclusionIsEffectiveAndNarrow(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	payload := "1' UNION SELECT password FROM users--"
	if v := in.Inspect(get("/v1/accounts/1", [2]string{"dpop", payload})); v.Block {
		t.Fatalf("CRS must not read the DPoP header (the gate verifies it): %+v", v)
	}
	if v := in.Inspect(get("/v1/accounts/1", [2]string{"referer", payload})); !v.Block {
		t.Fatalf("headers CRS reads at level 1 (Referer here) stay inspected: %+v", v)
	}
	if v := in.Inspect(get("/v1/accounts/1", [2]string{"cookie", "session=" + payload})); !v.Block {
		t.Fatalf("cookies stay inspected: %+v", v)
	}
}

// BK-WAF16: the body is inspected up to 64 KiB inclusive; one byte more is refused, never passed uninspected.
func TestBodyAtTheLimitIsInspected(t *testing.T) {
	in, _ := newInspector(t, ModeEnforce)
	limit := Default(ModeEnforce).BodyLimit
	tail := "&q=1%27%20UNION%20SELECT%20password%20FROM%20users--"
	if v := in.Inspect(post("/up", "application/x-www-form-urlencoded", "a="+strings.Repeat("a", limit-2))); v.Block {
		t.Fatalf("a clean body of exactly %d bytes is inspected and passes: %+v", limit, v)
	}
	if v := in.Inspect(post("/up", "application/x-www-form-urlencoded", "a="+strings.Repeat("a", limit-2-len(tail))+tail)); !v.Block || v.Status != 403 {
		t.Fatalf("an attack at the end of a %d byte body is seen: %+v", limit, v)
	}
	if v := in.Inspect(post("/up", "application/x-www-form-urlencoded", "a="+strings.Repeat("a", limit-1))); !v.Block || v.Status != 413 {
		t.Fatalf("a body of %d bytes is refused: %+v", limit+1, v)
	}
}

// BK-WAF30 and the Verdict contract: monitor never blocks an oversize body, but says enforce would (413), and logs a
// line the readiness evaluator counts as a would-block.
func TestMonitorReportsOversizeBodyAsWouldBlock(t *testing.T) {
	for _, m := range []Mode{ModeMonitor, ModeEnforce} {
		in, sink := newInspector(t, m)
		limit := Default(m).BodyLimit
		v := in.Inspect(post("/up?k=secret", "application/x-www-form-urlencoded", "a="+strings.Repeat("a", limit+5000)+"&q=1%27%20UNION%20SELECT%20password%20FROM%20users--"))
		if v.Block != (m == ModeEnforce) || !v.WouldBlock || v.Status != 413 {
			t.Fatalf("%s: got %+v", m, v)
		}
		var found bool
		for _, l := range sink.lines {
			if mt, ok := ParseWAFLine(l); ok && mt.Blocking() && mt.TxID == "req-1" && mt.Path == "/up" {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: the oversize refusal must be logged as a blocking match:\n%s", m, sink.all())
		}
		if strings.Contains(sink.all(), "secret") || strings.Contains(sink.all(), "UNION") {
			t.Fatalf("%s: log leaks request values:\n%s", m, sink.all())
		}
	}
}

func withMethod(r Request, m string) Request {
	r.Headers[0][1] = m
	return r
}

// A REST backend (PUT, PATCH, DELETE) is blocked by rule 911100 with the CRS default; with the methods declared,
// the same legitimate requests pass and attacks in them are still blocked.
func TestAllowedMethodsLetRESTThroughAndStillBlockAttacks(t *testing.T) {
	def, _ := newInspector(t, ModeEnforce)
	if v := def.Inspect(withMethod(get("/api/BasketItems/9"), "DELETE")); !v.Block {
		t.Fatalf("CRS default should refuse DELETE: %+v", v)
	}
	c := Default(ModeEnforce)
	c.AllowedMethods = RESTMethods
	in, err := NewInspector(c, &logSink{})
	if err != nil {
		t.Fatalf("NewInspector: %v", err)
	}
	for name, r := range map[string]Request{
		"delete": withMethod(get("/api/BasketItems/9"), "DELETE"),
		"put":    withMethod(post("/api/BasketItems/9", "application/json", `{"quantity":2}`), "PUT"),
		"patch":  withMethod(post("/api/Users/2", "application/json", `{"name":"Ana"}`), "PATCH"),
	} {
		if v := in.Inspect(r); v.Block {
			t.Fatalf("%s blocked: %+v", name, v)
		}
	}
	for name, r := range map[string]Request{
		"sqli in put":    withMethod(post("/api/BasketItems/9", "application/json", `{"quantity":"1 UNION SELECT password FROM users--"}`), "PUT"),
		"sqli in delete": withMethod(get("/api/BasketItems/9?id=1%27%20OR%20%271%27=%271"), "DELETE"),
		"trace":          withMethod(get("/"), "TRACE"),
	} {
		if v := in.Inspect(r); !v.Block {
			t.Fatalf("%s not blocked: %+v", name, v)
		}
	}
}
