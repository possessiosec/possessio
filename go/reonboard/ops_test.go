// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadWorld(t *testing.T) *world {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "contract", "reonboard-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cf contractFile
	if err := json.Unmarshal(raw, &cf); err != nil {
		t.Fatal(err)
	}
	return newWorld(t, &cf)
}

func (w *world) run(steps ...map[string]any) {
	w.t.Helper()
	for i, s := range steps {
		got, resp := w.step(s)
		w.check(w.t.Name(), i, s, got, resp)
	}
}

func st(kv ...any) map[string]any {
	m := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

var paranoiaStep = st("op", "bundle", "posture", "paranoia", "owner", "ops", "reviewInDays", 7.0,
	"signers", []any{map[string]any{"role": "control", "kid": "k"}}, "expect", st("ok", true))

func TestReviewApproveActivates(t *testing.T) { // BK-O24
	w := loadWorld(t)
	w.run(paranoiaStep, st("op", "onboard", "browser", "b1", "login", "vipaccount", "authenticator", "A", "expect", st("result", "held")))
	items := w.store.Reviews()
	if len(items) != 1 || items[0].Reason != "high_value" {
		t.Fatalf("%+v", items)
	}
	if err := w.eng.Review(items[0].ID, true, "reviewer-1"); err != nil {
		t.Fatal(err)
	}
	w.run(st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("status", 200.0, "session", true)))
	if !strings.Contains(strings.Join(w.sink.audit, "\n"), "reviewer=reviewer-1") {
		t.Fatal("revisão sem auditoria do revisor")
	}
}

func TestNoAddressGoesToReview(t *testing.T) { // BK-O22
	w := loadWorld(t)
	w.run(st("op", "onboard", "browser", "b1", "login", "noaddress", "authenticator", "A", "expect", st("result", "no_code")))
	if r := w.store.Reviews(); len(r) != 1 || r[0].Reason != "no_address" {
		t.Fatalf("%+v", r)
	}
}

func TestRecoveryNeedsTwoOperatorsInParanoiaAndQuarantines(t *testing.T) { // BK-O92
	w := loadWorld(t)
	w.run(paranoiaStep)
	ctx := context.Background()
	if _, err := w.eng.IssueRecovery(ctx, "alicemartins", []string{"op-1"}); err == nil {
		t.Fatal("um operador em paranoia")
	}
	code, err := w.eng.IssueRecovery(ctx, "alicemartins", []string{"op-1", "op-2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(w.relay.out) != 1 || w.relay.out[0].Kind != "notice" {
		t.Fatalf("aviso ao endereço: %+v", w.relay.out)
	}
	w.do("b1", "GET", OnboardPrefix, nil, "", nil)
	r := w.do("b1", "POST", OnboardPrefix+"/recover", form("recovery", code), ctForm, nil)
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	opts := jsonOf(t, r.Body)["publicKey"].(map[string]any)
	r = w.do("b1", "POST", OnboardPrefix+"/register", w.register(w.auths["A"], str(opts, "challenge")), "application/json", nil)
	if got := str(jsonOf(t, r.Body), "status"); got != CredQuarantined {
		t.Fatalf("status %q", got)
	}
	w.do("b2", "GET", OnboardPrefix, nil, "", nil)
	if r := w.do("b2", "POST", OnboardPrefix+"/recover", form("recovery", code), ctForm, nil); r.Status != 400 {
		t.Fatal("código de recuperação usado duas vezes")
	}
}

func TestSecondSignalWithin24hAsksForCode(t *testing.T) { // BK-O61
	w := loadWorld(t)
	w.run(st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active")))
	acct := Pseudonym(w.key, "alicemartins")
	w.eng.Report(S5, acct, "203.0.113.7")
	w.run(st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("status", 200.0, "session", true)))
	w.eng.Report(S5, acct, "203.0.113.7")
	w.run(st("op", "passkey", "browser", "b1", "authenticator", "A", "expect", st("next", "reverify")),
		st("op", "reverify", "browser", "b1", "login", "alicemartins", "expect", st("status", 200.0, "session", true)))
}

func TestRechallengeIsCappedPerAccount(t *testing.T) { // BK-O62
	w := loadWorld(t)
	acct := Pseudonym(w.key, "alicemartins")
	for i := 0; i < 5; i++ {
		w.eng.Report(S5, acct, "203.0.113.7")
	}
	if w.eng.Metrics()["rechallenge"] != 3 || !strings.Contains(strings.Join(w.sink.alarms, ","), "rechallenge_capped") {
		t.Fatalf("%v %v", w.eng.Metrics(), w.sink.alarms)
	}
}

func TestS8RaisesCriticalAlarm(t *testing.T) { // BK-O60 S8
	w := loadWorld(t)
	w.eng.Report(S8, Pseudonym(w.key, "alicemartins"), "203.0.113.7")
	if len(w.sink.alarms) != 1 || w.sink.alarms[0] != "gate_bypassed" || w.sink.events[0].Source != "203.0.113.0/24" {
		t.Fatalf("%v %+v", w.sink.alarms, w.sink.events)
	}
}

func TestEarlyEnrollmentOfferOncePer7Days(t *testing.T) { // BK-O20, §5.1
	w := loadWorld(t)
	r := w.do("b1", "POST", "/login", form("username", "alicemartins", "password", "alicemartins-pw"), ctForm, nil)
	if r.Status != 303 || r.Header.Get("Location") != OnboardPrefix+"/offer" {
		t.Fatalf("oferta: %d %q", r.Status, r.Header.Get("Location"))
	}
	before := len(w.relay.out)
	w.do("b1", "POST", OnboardPrefix+"/early", nil, "", nil)
	if len(w.relay.out) != before+1 || w.relay.out[before].Kind != "code" {
		t.Fatal("aceitar a oferta manda o código")
	}
	code := codeRe.FindString(w.relay.out[before].Text)
	if r := w.do("b1", "POST", OnboardPrefix+"/code", form("code", code), ctForm, nil); r.Status != 200 {
		t.Fatalf("código: %d %s", r.Status, r.Body)
	}
	if r := w.do("b2", "POST", "/login", form("username", "alicemartins", "password", "alicemartins-pw"), ctForm, nil); r.Status != 302 {
		t.Fatalf("segunda oferta em menos de 7 dias: %d", r.Status)
	}
}

func TestRetentionPurgesOldEdges(t *testing.T) { // BK-O82
	w := loadWorld(t)
	w.run(st("op", "onboard", "browser", "b1", "login", "alicemartins", "authenticator", "A", "expect", st("result", "active")))
	w.clock.t = w.clock.t.Add(91 * 24 * time.Hour)
	if n, err := w.eng.Purge(); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestOwnCookiesNeverReachTheApp(t *testing.T) {
	h := StripOwnCookies(map[string][]string{"Cookie": {"__Host-pk=a; app_session=b; __Host-possessio-pre=c"}})
	if h.Get("Cookie") != "app_session=b" {
		t.Fatalf("%q", h.Get("Cookie"))
	}
	if _, ok := cookie(map[string][]string{"Cookie": {"__Host-pk=a; __Host-pk=b"}}, CookiePK); ok {
		t.Fatal("cookie repetido é ambíguo")
	}
}

func TestNewRejectsUnsafeConfig(t *testing.T) {
	w := loadWorld(t)
	base := w.eng.cfg
	for _, mut := range []func(*Config){
		func(c *Config) { c.PseudonymKey = []byte("short") },
		func(c *Config) { c.OfficialAddress = "https://app.example.com" },
		func(c *Config) { c.LoginPath = "/login/../admin" },
		func(c *Config) { c.Origins = nil },
	} {
		c := base
		mut(&c)
		if _, err := New(c, w.eng.d); err == nil {
			t.Errorf("aceitou %+v", c)
		}
	}
}

// Uma resposta mais lenta que o piso vira oráculo de tempo: alarma para o operador subir o piso (ST-262).
type slowRelay struct {
	clock *fakeClock
	inner Relay
}

func (s slowRelay) Send(ctx context.Context, m Message) error {
	s.clock.t = s.clock.t.Add(1500 * time.Millisecond)
	return s.inner.Send(ctx, m)
}

func TestUniformFloorExceededAlarms(t *testing.T) {
	w := loadWorld(t)
	w.eng.d.Relay = slowRelay{clock: w.clock, inner: w.relay}
	w.run(st("op", "onboardLogin", "browser", "b1", "login", "alicemartins", "expect", st("status", 200.0)))
	if !strings.Contains(strings.Join(w.sink.alarms, ","), "uniform_floor_exceeded") {
		t.Fatalf("%v", w.sink.alarms)
	}
}
