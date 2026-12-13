// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package contract roda spec/contract/deceive-cases.json (S-0015 §9.2).
package contract

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/deceive"
	"possessiosec.com/possessio/go/deceive/schema"
	"possessiosec.com/possessio/go/deceive/zone"
)

const route = "/v1/accounts"

var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time          { return c.now }
func (c *clock) advance(d time.Duration) { c.now = c.now.Add(d) }

type audit struct{ events []deceive.AuditEvent }

func (a *audit) Record(e deceive.AuditEvent) { a.events = append(a.events, e) }

type m = map[string]any

func TestCases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "contract", "deceive-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := schema.ParseJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	doc := plain(v).(m)
	if doc["version"] != int64(1) {
		t.Fatalf("version %v", doc["version"])
	}
	cases := doc["cases"].([]any)
	if len(cases) < 150 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		c := c.(m)
		t.Run(c["id"].(string), func(t *testing.T) { run(t, c) })
	}
}

// plain troca os objetos ordenados do parser por mapas comuns, para os casos.
func plain(v any) any {
	switch x := v.(type) {
	case *schema.Object:
		out := m{}
		for _, k := range x.Keys {
			out[k] = plain(x.Get(k))
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plain(e)
		}
		return out
	default:
		return v
	}
}

func str(c m, k string) string {
	s, _ := c[k].(string)
	return s
}

func num(v any) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case float64:
		return x
	}
	panic(fmt.Sprintf("not a number: %v", v))
}

func integer(c m, k string) int { return int(num(c[k])) }

func floats(v any) []float64 {
	l := v.([]any)
	out := make([]float64, len(l))
	for i, e := range l {
		out[i] = num(e)
	}
	return out
}

func truthy(c m, k string) bool { b, _ := c[k].(bool); return b }

func eq(t *testing.T, want, got any, where ...any) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("%v: want %#v, got %#v", where, want, got)
	}
}

func run(t *testing.T, c m) {
	switch c["kind"] {
	case "classify":
		classify(t, c)
	case "gateReason":
		var reason *string
		if s, ok := c["reason"].(string); ok {
			reason = &s
		}
		eq(t, str(c, "expect"), deceive.OutcomeFromGate(c["forwarded"].(bool), reason).String())
	case "ks":
		got := deceive.KS(floats(c["a"]), floats(c["b"]))
		if math.Abs(got-num(c["expect"])) > 1e-12 {
			t.Fatalf("ks %v want %v", got, c["expect"])
		}
	case "readiness":
		r := deceive.Evaluate(deceive.DefaultCriteria(), evidence(c["evidence"].(m)))
		eq(t, c["expectReady"], r.Ready)
		codes := []any{}
		for _, f := range r.Failures {
			codes = append(codes, f[:strings.Index(f, ":")])
		}
		eq(t, c["expectFailures"], codes)
	case "readinessCriteria":
		k := c["criteria"].(m)
		_, err := deceive.NewCriteria(integer(k, "windowDays"), num(k["endpointCoverage"]), num(k["fieldCoverage"]), num(k["maxKsDistance"]), integer(k, "minEvents"))
		eq(t, c["expectValid"], err == nil, err)
	case "modes":
		modes(t, c)
	case "diversion":
		diversion(t, c)
	case "pathTemplate":
		eq(t, str(c, "expect"), schema.Normalize(str(c, "path")))
	case "formatValid":
		f, ok := schema.ParseFormat(str(c, "format"))
		if !ok {
			t.Fatal("format")
		}
		eq(t, c["expect"], schema.Valid(f, str(c, "value")))
	case "formatDetect":
		eq(t, str(c, "expect"), schema.Detect(str(c, "field"), str(c, "value")).String())
	case "learn":
		learn(t, c)
	case "openapi":
		doc, err := schema.WriteJSON(toOrdered(c["document"]))
		if err != nil {
			t.Fatal(err)
		}
		s, err := schema.LoadOpenAPI([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		checkSchema(t, c, s)
	case "canary":
		eq(t, str(c, "expect"), zone.NewCanaryMint([]byte(str(c, "key"))).Mint(str(c, "session"), str(c, "context")))
	case "canaryCheck":
		mint := zone.NewCanaryMint([]byte(str(c, "key")))
		got := mint.IsCanary(str(c, "value"))
		if truthy(c, "header") {
			got = mint.ContainsCanary(str(c, "value"))
		}
		eq(t, c["expect"], got)
	case "readerPath":
		eq(t, str(c, "expect"), zone.NewAgentDetector([]byte(str(c, "key"))).ReaderOnlyPath(str(c, "session")))
	case "content":
		eq(t, c["expectSafe"], zone.IsSafe(str(c, "text")))
	case "stages":
		stages(t, c)
	default:
		t.Fatalf("unknown kind %v", c["kind"])
	}
}

// toOrdered reconstrói objetos ordenados (as chaves dos casos vêm de mapas; a ordem não importa para o OpenAPI).
func toOrdered(v any) any {
	switch x := v.(type) {
	case m:
		o := schema.NewObject()
		for k, e := range x {
			o.Set(k, toOrdered(e))
		}
		return o
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = toOrdered(e)
		}
		return out
	default:
		return v
	}
}

func classify(t *testing.T, c m) {
	th := c["thresholds"].(m)
	ck := &clock{now: t0}
	thr, err := deceive.NewThresholds(integer(th, "invalidSignatureRepeats"), time.Duration(integer(th, "windowSeconds"))*time.Second, integer(th, "unknownRouteThreshold"), integer(th, "maxTrackedSources"))
	if err != nil {
		t.Fatal(err)
	}
	k := deceive.NewClassifier(thr, ck)
	for _, o := range c["steps"].([]any) {
		s := o.(m)
		if _, ok := s["advanceSeconds"]; ok {
			ck.advance(time.Duration(integer(s, "advanceSeconds")) * time.Second)
		}
		n := 1
		if _, ok := s["repeat"]; ok {
			n = integer(s, "repeat")
		}
		path := route
		if p, ok := s["path"].(string); ok {
			path = p
		}
		out, _ := deceive.ParseOutcome(str(s, "outcome"))
		got := false
		for r := 0; r < n; r++ {
			got = k.HighConfidence(deceive.GateEvent{Route: route, Source: str(s, "source"), Session: "s-" + str(s, "source"), Path: path, Outcome: out})
		}
		eq(t, s["expect"], got, s)
	}
}

func rangeList(from, n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = int64(from + i)
	}
	return out
}

func evidence(over m) deceive.Evidence {
	e := m{"windowDays": int64(14), "endpointsObserved": int64(20), "endpointsLearned": int64(19), "fieldsObserved": int64(200), "fieldsLearned": int64(196),
		"validatorsPass": true, "realLatencyMs": rangeList(100, 200), "fakeLatencyMs": rangeList(101, 200), "realSizeBytes": rangeList(100, 200),
		"fakeSizeBytes": rangeList(101, 200), "falsePositives": int64(0), "wouldDivert": int64(60)}
	for k, v := range over {
		e[k] = v
	}
	return deceive.Evidence{WindowDays: integer(e, "windowDays"), EndpointsObserved: integer(e, "endpointsObserved"), EndpointsLearned: integer(e, "endpointsLearned"),
		FieldsObserved: integer(e, "fieldsObserved"), FieldsLearned: integer(e, "fieldsLearned"), ValidatorsPass: e["validatorsPass"].(bool),
		RealLatencyMs: floats(e["realLatencyMs"]), FakeLatencyMs: floats(e["fakeLatencyMs"]), RealSizeBytes: floats(e["realSizeBytes"]),
		FakeSizeBytes: floats(e["fakeSizeBytes"]), FalsePositives: integer(e, "falsePositives"), WouldDivert: integer(e, "wouldDivert")}
}

func modeOp(md *deceive.RouteModes, s m) error {
	switch str(s, "op") {
	case "activate":
		a, err := deceive.NewActivation(str(s, "owner"), str(s, "legal"), str(s, "soc"))
		if err != nil {
			return err
		}
		md.Activate(route, a)
	case "recheck":
		md.Recheck(route, evidence(s["evidence"].(m)))
	case "falsePositive":
		md.OnFalsePositive(route)
	case "schemaChange":
		md.OnSchemaChange(route)
	case "applicationRelease":
		md.OnApplicationRelease(route)
	case "turnOff":
		md.TurnOff(route, "op")
	case "resume":
		return md.Resume(route, str(s, "actor"))
	default:
		panic("op " + str(s, "op"))
	}
	return nil
}

func modes(t *testing.T, c m) {
	a := &audit{}
	md := deceive.NewRouteModes(deceive.DefaultCriteria(), a, &clock{now: t0})
	for _, o := range c["steps"].([]any) {
		s := o.(m)
		err := modeOp(md, s)
		eq(t, truthy(s, "expectError"), err != nil, s, err)
		if want, ok := s["expectMode"]; ok {
			eq(t, want, md.Mode(route).String(), s)
		}
		if want, ok := s["expectAudit"].(m); ok {
			last := a.events[len(a.events)-1]
			eq(t, want["from"], last.From.String())
			eq(t, want["to"], last.To.String())
			eq(t, want["actor"], last.Actor)
			eq(t, want["alarm"], last.Alarm)
		}
		if _, ok := s["expectAuditCount"]; ok {
			eq(t, integer(s, "expectAuditCount"), len(a.events))
		}
	}
}

func diversion(t *testing.T, c m) {
	ck := &clock{now: t0}
	a := &audit{}
	md := deceive.NewRouteModes(deceive.DefaultCriteria(), a, ck)
	ex := deceive.NewExceptionList(ck)
	room := true
	maxSession := 1800
	if _, ok := c["maxSessionSeconds"]; ok {
		maxSession = integer(c, "maxSessionSeconds")
	}
	d := deceive.NewDiversion(md, deceive.NewClassifier(deceive.DefaultThresholds(), ck), ex, deceive.CapacityFunc(func(string) bool { return room }),
		time.Duration(maxSession)*time.Second, a, ck)
	labels := map[string]string{}
	for _, o := range c["steps"].([]any) {
		s := o.(m)
		switch str(s, "op") {
		case "event":
			out, _ := deceive.ParseOutcome(str(s, "outcome"))
			v := d.Decide(deceive.GateEvent{Route: route, Source: str(s, "source"), Session: str(s, "session"), Path: route, Outcome: out})
			eq(t, str(s, "expect"), v.Action.String(), s)
			eq(t, v.Action == deceive.Divert, v.Session != "")
			if v.Session != "" && len(v.Session) < 22 {
				t.Fatalf("short session id %q", v.Session)
			}
			if l, ok := s["label"].(string); ok {
				labels[l] = v.Session
			}
			if l, ok := s["sameAs"].(string); ok {
				eq(t, labels[l], v.Session)
			}
		case "advance":
			ck.advance(time.Duration(integer(s, "seconds")) * time.Second)
		case "room":
			room = s["value"].(bool)
		case "exception":
			if _, ok := s["validForSeconds"]; ok {
				ex.AddFor(str(s, "source"), "case", time.Duration(integer(s, "validForSeconds"))*time.Second)
			} else {
				ex.Add(str(s, "source"), "case")
			}
		case "release":
			d.Release(str(s, "source"), "op")
		case "falsePositive":
			if inc := d.ReportFalsePositive(route, str(s, "source"), "case"); inc.ID == "" {
				t.Fatal("incident without id")
			}
		case "expectMode":
			eq(t, s["value"], md.Mode(route).String())
		case "expectException":
			eq(t, s["value"], ex.Contains(str(s, "source")))
		case "expectWouldDivert":
			eq(t, integer(s, "value"), d.WouldDivert(route))
		case "expectFalsePositives":
			eq(t, integer(s, "value"), d.FalsePositives(route))
		default:
			if err := modeOp(md, s); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func learn(t *testing.T, c m) {
	l := schema.NewLearner(integer(c, "minSamples"))
	for _, o := range c["observations"].([]any) {
		s := o.(m)
		l.Observe(str(s, "method"), str(s, "path"), []byte(str(s, "body")))
	}
	sc := l.Snapshot()
	checkSchema(t, c, sc)
	js := sc.JSON()
	for _, a := range c["absent"].([]any) {
		if strings.Contains(js, a.(string)) {
			t.Fatalf("schema leaks %q", a)
		}
	}
	back, err := schema.SchemaFromJSON([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, js, back.JSON())
	if l, ok := c["expectMissingEndpoints"].([]any); ok {
		for _, o := range l {
			e := o.(m)
			if _, ok := sc.Endpoint(str(e, "method"), str(e, "path")); ok {
				t.Fatalf("unexpected endpoint %v", e)
			}
		}
	}
	if _, ok := c["expectFieldsUnlearned"]; ok {
		cov := sc.Coverage()
		eq(t, integer(c, "expectFieldsUnlearned"), cov.FieldsObserved-cov.FieldsLearned)
	}
}

func field(root *schema.Shape, path string) *schema.Shape {
	s := root
	for _, part := range strings.Split(path, ".") {
		arr := strings.HasSuffix(part, "[]")
		s = s.Property(strings.TrimSuffix(part, "[]"))
		if s == nil {
			return nil
		}
		if arr {
			s = s.Items
		}
	}
	return s
}

func checkSchema(t *testing.T, c m, sc *schema.LearnedSchema) {
	for _, o := range c["expectEndpoints"].([]any) {
		e := o.(m)
		ep, ok := sc.Endpoint(str(e, "method"), str(e, "path"))
		if !ok {
			t.Fatalf("missing endpoint %v", e["path"])
		}
		eq(t, e["pagination"], ep.Pagination.String(), e["path"])
		eq(t, e["learned"], ep.Learned, e["path"])
		for name, w := range e["fields"].(m) {
			want := w.(m)
			s := field(ep.Body, name)
			if s == nil {
				t.Fatalf("no field %s", name)
			}
			where := fmt.Sprint(e["path"], " ", name)
			if v, ok := want["type"]; ok {
				eq(t, v, s.Type.String(), where)
			}
			if v, ok := want["format"]; ok {
				eq(t, v, s.Format.String(), where)
			}
			if v, ok := want["enum"]; ok {
				got := []any{}
				for _, x := range s.Enum {
					got = append(got, x)
				}
				eq(t, v, got, where)
			}
			if _, ok := want["min"]; ok {
				eq(t, integer(want, "min"), s.MinLength, where)
			}
			if _, ok := want["max"]; ok {
				eq(t, integer(want, "max"), s.MaxLength, where)
			}
			if v, ok := want["stable"]; ok {
				eq(t, v, s.Stable, where)
			}
		}
	}
	cov := c["expectCoverage"].(m)
	got := sc.Coverage()
	eq(t, integer(cov, "endpointsObserved"), got.EndpointsObserved)
	eq(t, integer(cov, "endpointsLearned"), got.EndpointsLearned)
}

func stages(t *testing.T, c m) {
	p := zone.NewStagePolicy(zone.DefaultStageThresholds())
	s := zone.NewSessionState("stage-session", "src", t0)
	for _, o := range c["steps"].([]any) {
		st := o.(m)
		if truthy(st, "markLlm") {
			s.MarkLLMAgent()
		}
		if truthy(st, "tripBreaker") {
			s.TripCostBreaker()
		}
		if truthy(st, "exhaust") {
			s.ExhaustBudget()
		}
		n := 1
		if _, ok := st["repeat"]; ok {
			n = integer(st, "repeat")
		}
		var plan zone.ResponsePlan
		for r := 0; r < n; r++ {
			plan = p.Plan(s, zone.RequestSignals{FollowsLink: truthy(st, "followsLink")}, t0.Add(time.Duration(integer(st, "at"))*time.Second))
		}
		if v, ok := st["expectStage"]; ok {
			eq(t, v, plan.Stage.String(), st)
		}
		if v, ok := st["expectClose"]; ok {
			eq(t, v, plan.Close)
		}
		if _, ok := st["expectTextChars"]; ok {
			eq(t, integer(st, "expectTextChars"), plan.TextChars)
		}
	}
}
