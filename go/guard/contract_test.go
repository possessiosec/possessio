// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"strings"
	"testing"
	"time"
)

// GT-01, GT-02, GT-03, GT-05, GT-06 (BK-G10..G14, BK-G21, BK-G22).

func run(c *ContractSet, r *Request) (Decision, *RecordingTelemetry) {
	t := &RecordingTelemetry{}
	return New(t).Evaluate(policy(c), r), t
}

func TestValidRequestIsAllowedAndForwardedByteIdentical(t *testing.T) { // GT-05, BK-G21
	r := postOrder(validOrder)
	before := string(r.RawBody())
	d, _ := run(orders(t, "enforce"), r)
	if d.Action != Allow {
		t.Fatal(d)
	}
	if &r.RawBody()[0] != &r.body[0] || string(r.RawBody()) != before {
		t.Fatal("corpo mudou")
	}
}

func TestAdditionalFieldInEnforceIsRefusedWithPathAndNoValue(t *testing.T) { // GT-01
	// O canário é montado em tempo de execução: o teste prova que o valor não vaza, e um literal com cara de
	// segredo no código seria tratado como credencial pelo gosec (G101).
	secret := strings.Join([]string{"SEGREDO", "ZZ", "991"}, "-")
	d, tel := run(orders(t, "enforce"), postOrder(`{"sku":"ABC-1234","quantity":2,"`+secret+`":"`+secret+`"}`))
	if d.Action != Deny || d.Status != 400 || d.Reason != "contract_violation" || d.Violation != "additional_field" || d.FieldPath != "/" {
		t.Fatal(d)
	}
	if strings.Contains(d.String(), secret) || strings.Contains(tel.Dump(), secret) {
		t.Fatal("valor vazou")
	}
}

func TestFieldViolationsCarryTypedReasonAndPath(t *testing.T) { // BK-G10, BK-G14
	for _, c := range [][3]string{
		{`{"sku":"ABC-1234","quantity":0}`, "/quantity", "range"},
		{`{"sku":"ABC-1234","quantity":101}`, "/quantity", "range"},
		{`{"sku":"ABC-1234","quantity":"2"}`, "/quantity", "type"},
		{`{"sku":"ABC-1234","quantity":2.5}`, "/quantity", "type"},
		{`{"sku":"abc-1234","quantity":2}`, "/sku", "pattern"},
		{`{"sku":"ABC-12345","quantity":2}`, "/sku", "max_length"},
		{`{"quantity":2}`, "/sku", "required"},
		{`{"sku":null,"quantity":2}`, "/sku", "null"},
		{`{"sku":"ABC-1234","quantity":2,"buyer_cpf":"52998224724"}`, "/buyer_cpf", "format"},
		{`{"sku":"ABC-1234","quantity":2,"buyer_cpf":"11111111111"}`, "/buyer_cpf", "format"},
		{`{"sku":"ABC-1234","quantity":2,"delivery":"2026-02-30"}`, "/delivery", "format"},
		{`{"sku":"ABC-1234","quantity":2,"tags":["gift","vip"]}`, "/tags/1", "enum"},
		{`{"sku":"ABC-1234","quantity":2,"tags":["gift","gift","gift","gift"]}`, "/tags", "max_items"},
		{`[1,2]`, "/", "type"},
	} {
		d, _ := run(orders(t, "enforce"), postOrder(c[0]))
		if d.Action != Deny || d.Status != 400 || d.Violation != c[2] || d.FieldPath != c[1] {
			t.Errorf("%s: %v", c[0], d)
		}
	}
}

func TestFormattedCpfWithValidDigitsIsAccepted(t *testing.T) {
	if d, _ := run(orders(t, "enforce"), postOrder(`{"sku":"ABC-1234","quantity":2,"buyer_cpf":"529.982.247-25"}`)); d.Action != Allow {
		t.Fatal(d)
	}
}

func TestMonitorAllowsAndRecordsWouldDeny(t *testing.T) { // GT-02, BK-G13
	d, tel := run(orders(t, "monitor"), postOrder(`{"sku":"ABC-1234","quantity":2,"x":1}`))
	if d.Action != Allow || len(d.WouldDeny) != 1 || d.WouldDeny[0].Type != "additional_field" || d.WouldDeny[0].Path != "/" {
		t.Fatal(d)
	}
	if !hasEvent(tel, "would_deny") {
		t.Fatal("sem would_deny")
	}
}

func hasEvent(t *RecordingTelemetry, kind string) bool {
	for _, e := range t.Events() {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

func TestOffEvaluatesNothing(t *testing.T) {
	d, _ := run(orders(t, "off"), postOrder(`{"anything":1}`))
	if d.Action != Allow || len(d.WouldDeny) != 0 {
		t.Fatal(d)
	}
}

func TestUnknownRouteInCompleteSetIs404(t *testing.T) { // GT-03, BK-G12
	if d, _ := run(orders(t, "enforce"), NewRequest("GET", "/admin")); d.Status != 404 || d.Reason != "unknown_route" {
		t.Fatal(d)
	}
}

func TestUndeclaredMethodIs405AndUndeclaredContentTypeIs415(t *testing.T) {
	c := orders(t, "enforce")
	status := func(r *Request) int { d, _ := run(c, r); return d.Status }
	if s := status(NewRequest("DELETE", "/orders")); s != 405 {
		t.Fatal(s)
	}
	if s := status(NewRequest("POST", "/orders").Header("Content-Type", "text/xml").BodyString("<a/>")); s != 415 {
		t.Fatal(s)
	}
	if s := status(NewRequest("POST", "/orders").BodyString("{}")); s != 415 {
		t.Fatal(s)
	}
	if s := status(NewRequest("POST", "/orders").Header("Content-Type", "application/json; charset=iso-8859-1").BodyString(validOrder)); s != 415 {
		t.Fatal(s)
	}
	if s := status(NewRequest("POST", "/orders").Header("Content-Type", "application/json; charset=UTF-8").BodyString(validOrder)); s != 200 {
		t.Fatal(s)
	}
}

func TestBodyOnRouteWithoutBodyIsRefused(t *testing.T) {
	r := NewRequest("GET", "/orders/0f8fad5b-d9cb-469f-a165-70867728950e").Header("Content-Type", "application/json").BodyString("{}")
	if d, _ := run(orders(t, "enforce"), r); d.Status != 415 {
		t.Fatal(d)
	}
}

func TestUnknownRouteInPartialSetIsAllowedAndCountedForDiscovery(t *testing.T) {
	d, tel := run(ordersPartial(t), NewRequest("GET", "/reports/today"))
	if d.Action != Allow || !hasEvent(tel, "unknown_route_seen") {
		t.Fatal(d)
	}
}

func TestPathParametersFollowTheirSchema(t *testing.T) {
	c := orders(t, "enforce")
	if d, _ := run(c, NewRequest("GET", "/orders/0f8fad5b-d9cb-469f-a165-70867728950e")); d.Action != Allow {
		t.Fatal(d)
	}
	if d, _ := run(c, NewRequest("GET", "/orders/123")); d.Status != 400 || d.FieldPath != "path:id" || d.Violation != "format" {
		t.Fatal(d)
	}
}

func TestQueryParametersFollowTheirSchemaAndDuplicatesNeedArrays(t *testing.T) { // BK-G20
	c := orders(t, "enforce")
	base := "/orders/0f8fad5b-d9cb-469f-a165-70867728950e"
	if d, _ := run(c, NewRequest("GET", base+"?fields=full&expand=a&expand=b")); d.Action != Allow {
		t.Fatal(d)
	}
	if d, _ := run(c, NewRequest("GET", base+"?fields=full&fields=summary")); d.Reason != "ambiguous_input" || d.Violation != "duplicate_parameter" || d.FieldPath != "query:fields" {
		t.Fatal(d)
	}
	if d, _ := run(c, NewRequest("GET", base+"?debug=1")); d.Violation != "additional_field" || d.FieldPath != "query" {
		t.Fatal(d)
	}
	if d, _ := run(c, NewRequest("GET", base+"?expand=a&expand=b&expand=c&expand=d&expand=e")); d.Violation != "max_items" {
		t.Fatal(d)
	}
}

func TestFormBodyIsValidatedLikeAnObject(t *testing.T) {
	c := orders(t, "enforce")
	form := func(b string) *Request {
		return NewRequest("POST", "/login").Header("Content-Type", "application/x-www-form-urlencoded").BodyString(b)
	}
	if d, _ := run(c, form("user=ana%40example.com&remember=on")); d.Action != Allow {
		t.Fatal(d)
	}
	if d, _ := run(c, form("user=a&user=b")); d.Violation != "duplicate_parameter" {
		t.Fatal(d)
	}
	if d, _ := run(c, form("remember=on")); d.Violation != "required" || d.FieldPath != "/user" {
		t.Fatal(d)
	}
}

func TestBodyOverLimitIs413AndOpaqueRoutesSkipBodyRules(t *testing.T) { // GT-06, BK-G22
	c := orders(t, "enforce")
	if d, _ := run(c, postOrder(`{"sku":"ABC-1234","quantity":2,"note":"`+strings.Repeat("a", 5000)+`"}`)); d.Status != 413 || d.Reason != "body_too_large" {
		t.Fatal(d)
	}
	blob := make([]byte, 200_000)
	blob[0] = 0xff
	up := NewRequest("PUT", "/uploads/report-1").Header("Content-Type", "application/octet-stream").Body(blob)
	if d, _ := run(c, up); d.Action != Allow {
		t.Fatal(d)
	}
	if o := OpaqueRoutes(c); len(o) != 1 || o[0] != "PUT /uploads/{name}" {
		t.Fatal(o)
	}
}

func TestBodyLimitDefaultsToOneMebibyte(t *testing.T) {
	c := mustCompile(t, strings.Replace(text(t, "orders.guard.json"), `"max_body_bytes": 4096,`, "", 1))
	if d, _ := run(c, postOrder(`{"sku":"ABC-1234","quantity":2,"note":"`+strings.Repeat("a", 1024*1024)+`"}`)); d.Status != 413 {
		t.Fatal(d)
	}
}

// ---- GT-18, GT-19, GT-21 (BK-G90..G92) ----

func TestGuardWithoutPolicyAnswers503(t *testing.T) { // GT-19
	d := NewService(&RecordingTelemetry{}, nil).Evaluate(postOrder(validOrder))
	if d.Status != 503 || d.Reason != "guard_unavailable" || d.Action != Deny {
		t.Fatal(d)
	}
}

func TestInternalFailureOnEnforceRouteAnswers503(t *testing.T) { // GT-19
	s := NewService(&RecordingTelemetry{}, nil)
	s.Install(policy(orders(t, "enforce")))
	broken := postOrder(validOrder)
	broken.failOnBodyRead = true
	if d := s.Evaluate(broken); d.Status != 503 {
		t.Fatal(d)
	}
}

type brokenTelemetry struct{}

func (brokenTelemetry) Event(Event)                   { panic("sink down") }
func (brokenTelemetry) Latency(string, time.Duration) { panic("sink down") }

func TestTelemetryFailureNeverChangesTheDecision(t *testing.T) { // BK-G90
	g := New(brokenTelemetry{})
	if d := g.Evaluate(policy(orders(t, "enforce")), postOrder(validOrder)); d.Action != Allow {
		t.Fatal(d)
	}
	if d := g.Evaluate(policy(orders(t, "enforce")), postOrder(`{"x":1}`)); d.Status != 400 {
		t.Fatal(d)
	}
}

func TestLogsAndDecisionsCarryNoRawValues(t *testing.T) { // GT-18, BK-G92
	tel := &RecordingTelemetry{}
	g := New(tel)
	bodies := []string{
		`{"sku":"ZZ-SECRET-1","quantity":2}`,
		`{"sku":"ABC-1234","quantity":77777}`,
		`{"sku":"ABC-1234","quantity":2,"buyer_cpf":"39053344705X"}`,
		`{"sku":"ABC-1234","quantity":2,"tags":["SECRET-TAG"]}`,
		`{"sku":"ABC-1234","quantity":2,"SECRET-KEY":"SECRET-VAL"}`,
		`{"sku":"ABC-1234","quantity":2,"note":"SECRET-NOTE` + strings.Repeat("x", 200) + `"}`,
	}
	var all strings.Builder
	for _, b := range bodies {
		all.WriteString(g.Evaluate(policy(orders(t, "enforce")), postOrder(b)).String())
		d := g.Evaluate(policy(orders(t, "monitor")), postOrder(b))
		all.WriteString(d.String())
		for _, v := range d.WouldDeny {
			all.WriteString(v.Type + v.Path + v.Reason)
		}
	}
	all.WriteString(g.Evaluate(policy(orders(t, "enforce")), NewRequest("GET", "/orders/SECRET-ID")).String())
	all.WriteString(g.Evaluate(policy(orders(t, "enforce")), NewRequest("GET", "/orders/0f8fad5b-d9cb-469f-a165-70867728950e?SECRET-Q=SECRET-QV")).String())
	all.WriteString(tel.Dump())
	for _, s := range []string{"ZZ-SECRET-1", "77777", "39053344705X", "SECRET-TAG", "SECRET-KEY", "SECRET-VAL", "SECRET-NOTE", "SECRET-ID", "SECRET-Q", "SECRET-QV"} {
		if strings.Contains(all.String(), s) {
			t.Error("vazou", s)
		}
	}
}

func TestLatencyIsMeasuredPerRouteAndBudgetOverrunsAlarmWithoutSkipping(t *testing.T) { // GT-21, BK-G91
	tel := &RecordingTelemetry{}
	g := New(tel)
	p := policy(orders(t, "enforce"))
	for i := 0; i < 500; i++ {
		g.Evaluate(p, postOrder(validOrder))
	}
	p50, p99 := tel.Percentile("POST /orders", 50), tel.Percentile("POST /orders", 99)
	if p50 <= 0 || p99 < p50 {
		t.Fatal(p50, p99)
	}
	zero := time.Duration(-1)
	z := &Policy{Contracts: orders(t, "enforce"), Options: Options{LatencyBudgetOverride: &zero}}
	if d := g.Evaluate(z, postOrder(`{"sku":"ABC-1234","quantity":0}`)); d.Status != 400 {
		t.Fatal(d)
	}
	if !hasEvent(tel, "latency_budget_exceeded") {
		t.Fatal("sem alarme")
	}
	if p99 > 2*time.Millisecond {
		t.Logf("p99 %v acima de 2 ms (máquina carregada?)", p99)
	}
}
