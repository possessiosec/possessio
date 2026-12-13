// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"crypto/ecdsa"
	"strings"
	"testing"
)

// Casos GT-08..GT-11, GT-16, BK-G30..G35, BK-G81, A1, P-E).

const denyMatchLine = "\"action\": \"deny_match\",\n  \"match\": {\"pattern\": \".*('|--|;).*\"},"

func patchOn(t *testing.T, json string, c *ContractSet) *VirtualPatch {
	t.Helper()
	p, err := CompilePatch([]byte(json), c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func tightenPatch(t *testing.T, body string) string {
	return strings.Replace(text(t, "patch-note-sqli.json"), denyMatchLine, "\"action\": \"tighten\",\n  \"tighten\": "+body+",", 1)
}

func TestDenyMatchPatchRefusesTheEvidenceAndKeepsValidTraffic(t *testing.T) {
	c := orders(t, "enforce")
	p := patchOn(t, text(t, "patch-note-sqli.json"), c)
	tel := &RecordingTelemetry{}
	g := New(tel)
	d := g.Evaluate(policy(c, p), p.Evidence())
	if d.Action != Deny || d.Reason != "virtual_patch" || d.Violation != "VP-0001" || d.FieldPath != "/note" {
		t.Fatal(d)
	}
	if d := g.Evaluate(policy(c, p), postOrder(validOrder)); d.Action != Allow {
		t.Fatal(d)
	}
	if strings.Contains(tel.Dump(), "OR 1=1") {
		t.Fatal("valor vazou")
	}
}

func TestTighteningPatchNarrowsAField(t *testing.T) {
	c := orders(t, "enforce")
	p := patchOn(t, tightenPatch(t, `{"max_length": 10}`), c)
	g := New(&RecordingTelemetry{})
	if d := g.Evaluate(policy(c, p), postOrder(`{"sku":"ABC-1234","quantity":1,"note":"`+strings.Repeat("a", 11)+`"}`)); d.Reason != "virtual_patch" || d.FieldPath != "/note" {
		t.Fatal(d)
	}
	if d := g.Evaluate(policy(c, p), postOrder(`{"sku":"ABC-1234","quantity":1,"note":"short"}`)); d.Action != Allow {
		t.Fatal(d)
	}
}

func TestBlockRouteAndStepUpRestrictTheWholeRoute(t *testing.T) {
	c := orders(t, "enforce")
	block := strings.Replace(strings.Replace(text(t, "patch-note-sqli.json"), denyMatchLine, `"action": "block_route",`, 1), `, "field": "/note"`, "", 1)
	g := New(&RecordingTelemetry{})
	if d := g.Evaluate(policy(c, patchOn(t, block, c)), postOrder(validOrder)); d.Status != 403 || d.Reason != "virtual_patch" {
		t.Fatal(d)
	}
	step := strings.Replace(block, `"action": "block_route"`, `"action": "step_up"`, 1)
	if d := g.Evaluate(policy(c, patchOn(t, step, c)), postOrder(validOrder)); d.Action != StepUp || d.Status != 401 {
		t.Fatal(d)
	}
}

func TestWideningTightenIsRefusedByTheCompiler(t *testing.T) { // GT-08, BK-G31
	c := orders(t, "enforce")
	for _, b := range []string{`{"max_length": 500}`, `{"enum": ["a", "b"], "max_length": 200}`, `{"nullable": true}`,
		`{"type": "integer"}`, `{"additional_fields": "allow"}`, `{"format": "uuid", "max_length": 141}`} {
		_, err := CompilePatch([]byte(tightenPatch(t, b)), c)
		if err == nil || !strings.Contains(err.Error(), "restrict") {
			t.Error(b, err)
		}
	}
}

func TestRangeAndEnumMustNarrow(t *testing.T) { // GT-08
	c := orders(t, "enforce")
	on := func(b, field string) error {
		_, err := CompilePatch([]byte(strings.Replace(tightenPatch(t, b), `"field": "/note"`, `"field": "`+field+`"`, 1)), c)
		return err
	}
	if on(`{"maximum": 1000}`, "/quantity") == nil || on(`{"minimum": 0}`, "/quantity") == nil || on(`{"enum": ["gift", "vip"]}`, "/tags/*") == nil {
		t.Fatal("alargou")
	}
	if err := on(`{"maximum": 10}`, "/quantity"); err != nil {
		t.Fatal(err)
	}
	if err := on(`{"enum": ["gift"]}`, "/tags/*"); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedPatchesAreRefused(t *testing.T) { // BK-G30, BK-G31
	c := orders(t, "enforce")
	base := text(t, "patch-note-sqli.json")
	for _, r := range [][2]string{
		{`"action": "deny_match"`, `"action": "allow"`},
		{`"action": "deny_match"`, `"action": "rewrite"`},
		{`"action": "deny_match"`, `"action": "budget"`},
		{`"expires_at": "2027-01-15T00:00:00Z"`, `"expires_at": "2027-06-01T00:00:00Z"`},
		{`"field": "/note"`, `"field": "/undeclared"`},
		{`"route": "POST /orders"`, `"route": "POST /nowhere"`},
		{`"release": "2026.11.1"`, `"release": "2026.10.9"`},
		{`"owner": "team-orders",`, ""},
		{`"reference": "CWE-89",`, ""},
	} {
		if _, err := CompilePatch([]byte(strings.Replace(base, r[0], r[1], 1)), c); err == nil {
			t.Error("aceitou", r)
		}
	}
}

func TestCiSignsOnlyWhenEvidenceIsRefusedAndRegressionCorpusPasses(t *testing.T) { // GT-09, BK-G32
	c := orders(t, "enforce")
	p := patchOn(t, text(t, "patch-note-sqli.json"), c)
	corpus := []*Request{postOrder(validOrder), postOrder(`{"sku":"ABC-1234","quantity":3,"note":"deliver after 6pm"}`)}
	if ok, why := PatchCheck(p, policy(c), corpus); !ok {
		t.Fatal(why)
	}
	ok, why := PatchCheck(p, policy(c), []*Request{postOrder(`{"sku":"ABC-1234","quantity":3,"note":"ring twice; thanks"}`)})
	if ok || !strings.Contains(why[0], "regression") {
		t.Fatal(why)
	}
	weak := patchOn(t, strings.Replace(text(t, "patch-note-sqli.json"), "x' OR 1=1 --", "harmless", 1), c)
	ok, why = PatchCheck(weak, policy(c), corpus)
	if ok || !strings.Contains(why[0], "evidence") {
		t.Fatal(why)
	}
}

func TestMonitorPatchOnlyRecords(t *testing.T) {
	c := orders(t, "enforce")
	p := patchOn(t, strings.Replace(text(t, "patch-note-sqli.json"), `"mode": "enforce"`, `"mode": "monitor"`, 1), c)
	d := New(&RecordingTelemetry{}).Evaluate(policy(c, p), p.Evidence())
	if d.Action != Allow || d.WouldDeny[0].Type != "VP-0001" {
		t.Fatal(d)
	}
}

func TestRetiredPatchNoLongerApplies(t *testing.T) { // BK-G35
	c := orders(t, "enforce")
	p := patchOn(t, text(t, "patch-note-sqli.json"), c).WithMode(Monitor, true)
	if d := New(&RecordingTelemetry{}).Evaluate(policy(c, p), p.Evidence()); d.Action != Allow || len(d.WouldDeny) != 0 {
		t.Fatal(d)
	}
}

// ---- A1 (ST-117) e P-E ----

const attack = `{"sku":"ABC-1234","quantity":1,"note":"x' OR 1=1 --"}`

func bypass(t *testing.T, c *ContractSet, r *Request) Decision {
	p := patchOn(t, text(t, "patch-note-sqli.json"), orders(t, "enforce"))
	return New(&RecordingTelemetry{}).Evaluate(policy(c, p), r)
}

func post(target, body string) *Request {
	return NewRequest("POST", target).Header("Content-Type", "application/json").BodyString(body)
}

func TestExtraQueryParameterDoesNotSkipTheBodyPatch(t *testing.T) {
	if d := bypass(t, orders(t, "monitor"), post("/orders?x=1", attack)); d.Action != Deny || d.Violation != "VP-0001" {
		t.Fatal(d)
	}
}

func TestInvalidPathOrQueryInMonitorStillReadsTheBody(t *testing.T) {
	if d := bypass(t, orders(t, "monitor"), post("/orders?x=1&x=2", attack)); d.Action != Deny {
		t.Fatal(d)
	}
}

func TestDuplicateKeyBodyIsRefusedWhenABodyPatchIsEnforced(t *testing.T) {
	dup := `{"sku":"ABC-1234","quantity":1,"note":"ok","note":"x' OR 1=1 --"}`
	if d := bypass(t, orders(t, "monitor"), post("/orders", dup)); d.Action != Deny || d.Violation != "VP-0001" {
		t.Fatal(d)
	}
}

func TestHeadersOnlyRequestWithBodyIsRefusedWhenABodyPatchIsEnforced(t *testing.T) {
	r := NewRequest("POST", "/orders").Header("Content-Type", "application/json").Header("Content-Length", "52").HeadersOnly()
	if d := bypass(t, orders(t, "monitor"), r); d.Action != Deny || d.Violation != "VP-0001" {
		t.Fatal(d)
	}
	r = NewRequest("POST", "/orders").Header("Content-Type", "application/json").Header("Transfer-Encoding", "chunked").HeadersOnly()
	if d := bypass(t, orders(t, "monitor"), r); d.Action != Deny {
		t.Fatal(d)
	}
}

func TestHeadersOnlyRequestWithoutBodyStillPasses(t *testing.T) {
	r := NewRequest("POST", "/orders").Header("Content-Type", "application/json").Header("Content-Length", "0").HeadersOnly()
	if d := bypass(t, orders(t, "monitor"), r); d.Action != Allow {
		t.Fatal(d)
	}
}

// BAT-GATE-03: sem corpo visto e sem Content-Length nem Transfer-Encoding (HTTP/2 com corpo, Envoy sem
// with_request_body) o corpo é ilegível; só um Content-Length: 0 explícito prova que não há corpo.
func TestHeadersOnlyRequestWithoutLengthIsRefusedWhenABodyPatchIsEnforced(t *testing.T) {
	for _, m := range []string{"monitor", "enforce"} {
		r := NewRequest("POST", "/orders").Header("Content-Type", "application/json").HeadersOnly()
		if d := bypass(t, orders(t, m), r); d.Action != Deny || d.Violation != "VP-0001" {
			t.Fatal(m, d)
		}
	}
}

// BAT-GATE-04/07: ambiguidade nos cabeçalhos com o conjunto em monitor não devolve o veredito do conjunto antes
// dos patches; o corpo ambíguo é ilegível e o patch de corpo em enforce recusa (P-E, A1).
func TestAmbiguousHeadersInMonitorStillApplyEnforcedPatches(t *testing.T) {
	for name, r := range map[string]*Request{
		"gzip":           post("/orders", attack).Header("Content-Encoding", "gzip"),
		"content-length": post("/orders", attack).Header("Content-Length", "5"),
		"cl+te":          post("/orders", attack).Header("Content-Length", "52").Header("Transfer-Encoding", "chunked"),
		"dois tipos":     post("/orders", attack).Header("Content-Type", "text/plain"),
	} {
		if d := bypass(t, orders(t, "monitor"), r); d.Action != Deny || d.Violation != "VP-0001" {
			t.Fatal(name, d)
		}
	}
}

// Alvo ambíguo não casa rota; com o conjunto em monitor, patch em enforce do mesmo método recusa.
func TestAmbiguousTargetInMonitorIsRefusedWhenAPatchIsEnforced(t *testing.T) {
	if d := bypass(t, orders(t, "monitor"), post("/x/../orders", attack)); d.Action != Deny || d.Violation != "VP-0001" {
		t.Fatal(d)
	}
	// outro método: nenhum patch em enforce poderia casar, então vale o monitor do conjunto
	r := NewRequest("GET", "/x/../orders")
	if d := bypass(t, orders(t, "monitor"), r); d.Action != Allow || len(d.WouldDeny) != 1 {
		t.Fatal(d)
	}
}

// Ambiguidade em monitor sem patch em enforce continua só registrando.
func TestAmbiguousHeadersInMonitorWithoutPatchOnlyRecords(t *testing.T) {
	r := post("/orders", validOrder).Header("Content-Encoding", "gzip")
	if d := New(&RecordingTelemetry{}).Evaluate(policy(orders(t, "monitor")), r); d.Action != Allow || len(d.WouldDeny) != 1 {
		t.Fatal(d)
	}
}

func TestEnforcedPatchStillAppliesOnARouteWithContractOff(t *testing.T) { // P-E
	off := mustCompile(t, strings.Replace(text(t, "orders.guard.json"), `"max_body_bytes": 4096,`, `"max_body_bytes": 4096, "mode": "off",`, 1))
	if d := bypass(t, off, post("/orders", attack)); d.Action != Deny {
		t.Fatal(d)
	}
	if d := bypass(t, off, post("/orders", validOrder)); d.Action != Allow {
		t.Fatal(d)
	}
}

func TestApplicationOffStillTurnsEverythingOff(t *testing.T) {
	if d := bypass(t, orders(t, "off"), post("/orders", attack)); d.Action != Allow {
		t.Fatal(d)
	}
}

func TestValidTrafficIsUntouched(t *testing.T) {
	for _, m := range []string{"monitor", "enforce"} {
		if d := bypass(t, orders(t, m), post("/orders", validOrder)); d.Action != Allow {
			t.Fatal(m, d)
		}
	}
}

// ---- pacote ----

func notes(t *testing.T, maxLength string) *ContractSet {
	return mustCompile(t, strings.Replace(text(t, "orders.guard.json"), `"max_length": 140`, `"max_length": `+maxLength, 1))
}

func sign(t *testing.T, e *SignedEnvelope, kid, role string) *SignedEnvelope {
	k := map[string]*ecdsa.PrivateKey{"alice": testKeys.alice, "bob": testKeys.bob, "mallory": testKeys.mallory, "cp-1": testKeys.control}[kid]
	out, err := e.Sign(kid, role, k)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func human(t *testing.T, seq int64, c *ContractSet, p []*VirtualPatch, who ...string) *SignedEnvelope {
	e := BuildBundle(seq, KindHuman, c, p)
	for _, w := range who {
		e = sign(t, e, w, "human")
	}
	return e
}

func plane(t *testing.T, seq int64, kind BundleKind, c *ContractSet, p []*VirtualPatch) *SignedEnvelope {
	return sign(t, BuildBundle(seq, kind, c, p), "cp-1", "control_plane")
}

func verifier() *Verifier { return NewVerifier(testKeys.humans(), testKeys.plane()) }

func mustAccept(t *testing.T, v *Verifier, e *SignedEnvelope) *Policy {
	t.Helper()
	p, err := v.Accept(e)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustRefuse(t *testing.T, v *Verifier, e *SignedEnvelope) string {
	t.Helper()
	_, err := v.Accept(e)
	if err == nil {
		t.Fatal("aceitou")
	}
	return err.Error()
}

func TestFirstBundleNeedsOneHumanAndUnsignedIsRefused(t *testing.T) { // BK-G81
	v := verifier()
	mustRefuse(t, v, BuildBundle(1, KindHuman, notes(t, "140"), nil))
	mustRefuse(t, v, human(t, 1, notes(t, "140"), nil, "mallory"))
	if p := mustAccept(t, v, human(t, 1, notes(t, "140"), nil, "alice")); p.Contracts.Digest() != notes(t, "140").Digest() {
		t.Fatal("digest")
	}
}

func TestWideningNeedsTwoDistinctHumans(t *testing.T) { // GT-16, BK-R14
	v := verifier()
	mustAccept(t, v, human(t, 1, notes(t, "140"), nil, "alice"))
	if e := mustRefuse(t, v, human(t, 2, notes(t, "500"), nil, "alice")); !strings.Contains(e, "two") {
		t.Fatal(e)
	}
	mustRefuse(t, v, human(t, 2, notes(t, "500"), nil, "alice", "alice"))
	mustAccept(t, v, human(t, 2, notes(t, "500"), nil, "alice", "bob"))
}

func TestTighteningNeedsOneHumanAndSequenceCannotGoBack(t *testing.T) {
	v := verifier()
	mustAccept(t, v, human(t, 5, notes(t, "140"), nil, "alice"))
	mustAccept(t, v, human(t, 6, notes(t, "100"), nil, "bob"))
	mustRefuse(t, v, human(t, 6, notes(t, "90"), nil, "alice"))
	mustRefuse(t, v, human(t, 4, notes(t, "90"), nil, "alice"))
}

func TestRemovingAPatchOrDemotingByHandIsWidening(t *testing.T) {
	v := verifier()
	p := patchOn(t, text(t, "patch-note-sqli.json"), notes(t, "140"))
	mustAccept(t, v, human(t, 1, notes(t, "140"), []*VirtualPatch{p}, "alice"))
	mustRefuse(t, v, human(t, 2, notes(t, "140"), nil, "alice"))
	mustRefuse(t, v, human(t, 2, notes(t, "140"), []*VirtualPatch{p.WithMode(Monitor, false)}, "alice"))
	mustAccept(t, v, human(t, 2, notes(t, "140"), nil, "alice", "bob"))
}

func TestWideningDetectorCoversModesRoutesAndFields(t *testing.T) {
	base := orders(t, "enforce")
	o := text(t, "orders.guard.json")
	if !Widens(base, orders(t, "monitor")) || !Widens(base, ordersPartial(t)) || !Widens(base, notes(t, "141")) {
		t.Fatal("não viu alargar")
	}
	if Widens(base, notes(t, "139")) || Widens(orders(t, "monitor"), base) {
		t.Fatal("apertar contou como alargar")
	}
	for _, r := range [][2]string{
		{`, "enum": ["gift", "urgent"]`, ""},
		{`"quantity": {"type": "integer"`, `"coupon": {"type": "string"}, "quantity": {"type": "integer"`},
		{`"required": ["sku", "quantity"]`, `"required": ["sku"]`},
	} {
		if !Widens(base, mustCompile(t, strings.Replace(o, r[0], r[1], 1))) {
			t.Error("não viu alargar", r)
		}
	}
}

func TestControlPlaneKeyCannotSignHumanBundles(t *testing.T) {
	v := verifier()
	mustAccept(t, v, human(t, 1, notes(t, "140"), nil, "alice"))
	mustRefuse(t, v, plane(t, 2, KindHuman, notes(t, "100"), nil))
	// a chave de uma pessoa no papel control_plane também não vale
	mustRefuse(t, v, sign(t, BuildBundle(2, KindAutoPromotion, notes(t, "100"), nil), "alice", "control_plane"))
}

func TestAutoPromotionMayOnlyTightenAndCannotCarryNewPatches(t *testing.T) { // BK-G62, BK-G65
	v := verifier()
	mustAccept(t, v, human(t, 1, notes(t, "140"), nil, "alice"))
	mustRefuse(t, v, plane(t, 2, KindAutoPromotion, notes(t, "500"), nil))
	p := patchOn(t, text(t, "patch-note-sqli.json"), notes(t, "100"))
	mustRefuse(t, v, plane(t, 2, KindAutoPromotion, notes(t, "100"), []*VirtualPatch{p}))
	mustAccept(t, v, plane(t, 2, KindAutoPromotion, notes(t, "100"), nil))
}

func TestAutoDemotionOnlyReturnsToAKnownVersionOrLowersModes(t *testing.T) { // BK-G33, BK-G66
	v := verifier()
	mustAccept(t, v, human(t, 1, orders(t, "monitor"), nil, "alice"))
	mustAccept(t, v, human(t, 2, orders(t, "enforce"), nil, "alice"))
	mustAccept(t, v, plane(t, 3, KindAutoDemotion, orders(t, "monitor"), nil))
	mustRefuse(t, v, plane(t, 4, KindAutoDemotion, notes(t, "900"), nil))
}

func TestServiceKeepsTheLastValidBundle(t *testing.T) { // BK-G90, BK-R
	tel := &RecordingTelemetry{}
	s := NewService(tel, verifier())
	if !s.InstallBundle(human(t, 1, notes(t, "140"), nil, "alice")) {
		t.Fatal("recusou")
	}
	if s.InstallBundle(human(t, 2, notes(t, "500"), nil, "alice")) || !hasEvent(tel, "bundle_refused") {
		t.Fatal("aceitou alargar com uma pessoa")
	}
	if d := s.Evaluate(postOrder(`{"sku":"ABC-1234","quantity":1,"note":"` + strings.Repeat("a", 200) + `"}`)); d.Status != 400 {
		t.Fatal(d)
	}
}

func TestTamperedPayloadLosesItsSignatures(t *testing.T) {
	e := human(t, 1, notes(t, "140"), nil, "alice")
	tampered := &SignedEnvelope{payload: []byte(strings.Replace(string(e.payload), `"max_length":140`, `"max_length":999`, 1)), Signatures: e.Signatures}
	if string(tampered.payload) == string(e.payload) {
		t.Fatal("adulteração não aplicada")
	}
	mustRefuse(t, verifier(), tampered)
}
