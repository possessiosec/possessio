// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/egress"
	"possessiosec.com/possessio/go/telemetry"
	"possessiosec.com/possessio/go/telemetry/syslog"
)

// Valores falsos de teste: um CPF de exemplo, o cartão de teste da Visa e um token inventado.
const (
	fakeCPF   = "123.456.789-09"
	fakeCard  = "4111 1111 1111 1111"
	fakeToken = "tok_test_FAKE0000000000000000"
)

func cleanOCSF(t *testing.T, line string) (string, telemetry.Event, bool) {
	t.Helper()
	san, err := telemetry.NewSanitizer("t1", make([]byte, 32), "h", &telemetry.Drops{})
	if err != nil {
		t.Fatal(err)
	}
	rs := must(t)((&Egress{}).Parse(line))
	if len(rs) != 1 {
		return "", telemetry.Event{}, false
	}
	e, ok := san.Clean(rs[0])
	if !ok {
		t.Fatalf("refused: %s", line)
	}
	return syslog.OCSF(e), e, true
}

func noValue(t *testing.T, where, s string, values ...string) {
	t.Helper()
	for _, v := range values {
		if strings.Contains(s, v) || strings.Contains(s, strings.ReplaceAll(v, " ", "")) {
			t.Fatalf("%s carries %q:\n%s", where, v, s)
		}
	}
}

// ST-1279, BK-T88, BK-QC34: from the answer to the SIEM, nothing of the customer's data goes out. The guard reads an
// answer with a document number, a card, a token and the canary of another customer; each finding, read by the
// telemetry and written as OCSF, has none of them, nor the user names. The canary of another customer delivered to a
// known user is an alert; the user's own canary gives no finding at all.
func TestEgressFindingCarriesNoCustomerValue(t *testing.T) {
	canAna, err := egress.NewCanary()
	if err != nil {
		t.Fatal(err)
	}
	canBia, err := egress.NewCanary()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := egress.ParseConfig([]byte(`{"routes":[{"id":"conta","prefix":"/conta/","relations":["cross_account","owner_field"],
		"owner_fields":["$.account_id"]}],"session":{"login_path":"/login","user_field":"username","cookie":"SID","success_location":"/home"}}`))
	if err != nil {
		t.Fatal(err)
	}
	ow, err := egress.ParseOwners([]byte(`{"canaries":[{"value":"` + canAna + `","owners":["ana"]},{"value":"` + canBia + `","owners":["bia"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	g := egress.New(cfg, ow, egress.DefaultModes(), egress.Options{Key: []byte("k"), Event: func(e egress.Event) {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}})
	hs := func(kv ...string) egress.Request {
		r := egress.Request{Headers: [][2]string{{":authority", "app.example.com"}, {"x-request-id", "rid-1"}}}
		for i := 0; i+1 < len(kv); i += 2 {
			r.Headers = append(r.Headers, [2]string{kv[i], kv[i+1]})
		}
		return r
	}
	x, _ := g.Request(hs(":method", "POST", ":path", "/login"))
	g.RequestBody(x, []byte("username=ana&password=x"))
	g.ResponseHeaders(x, 302, [][2]string{{"location", "/home"}, {"set-cookie", "SID=s-ana"}})
	answer := func(body string) {
		x, _ := g.Request(hs(":method", "GET", ":path", "/conta/7", "cookie", "SID=s-ana"))
		g.ResponseHeaders(x, 200, [][2]string{{"content-type", "application/json"}})
		g.ResponseBody(x, []byte(body))
	}
	answer(`{"account_id":"ana","note":"` + canAna + `"}`)
	if len(lines) != 0 {
		t.Fatalf("ana's own record gave findings: %v", lines)
	}
	answer(`{"account_id":"` + fakeCPF + `","card":"` + fakeCard + `","token":"` + fakeToken + `","note":"` + canBia + `"}`)
	alerts := 0
	for _, l := range lines {
		noValue(t, "egress.jsonl", l, fakeCPF, fakeCard, fakeToken, canBia, canAna, `"ana"`, `"bia"`)
		out, e, ok := cleanOCSF(t, l)
		if !ok {
			t.Fatalf("finding not sent: %s", l)
		}
		noValue(t, "OCSF", out, fakeCPF, fakeCard, fakeToken, canBia, canAna, `"ana"`, `"bia"`, "s-ana")
		if e.Reason == "egress.CROSS_ACCOUNT" && e.Severity == telemetry.Alert {
			alerts++
		}
	}
	if len(lines) != 2 || alerts != 1 {
		t.Fatalf("want an owner field finding and a cross-account alert: %d alerts in %v", alerts, lines)
	}
}

// A line that is not what possessio-egress writes (altered file, faulty version) does not carry its values to the SIEM.
func TestEgressLineWithValuesInPlaceOfPseudonyms(t *testing.T) {
	b, err := json.Marshal(egress.Event{Time: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), App: fakeCPF, Route: fakeCard,
		Relation: "owner_field", Outcome: "would_block", Identity: fakeToken, Tx: "rid-2", Holder: fakeCPF, Owner: fakeCard})
	if err != nil {
		t.Fatal(err)
	}
	out, e, ok := cleanOCSF(t, string(b))
	if !ok {
		t.Fatal("the finding itself still goes out")
	}
	noValue(t, "OCSF", out, fakeCPF, fakeCard, fakeToken)
	if e.Attrs["rid"] != "rid-2" || e.Attrs["relation"] != "owner_field" {
		t.Fatalf("the well-formed attributes stay: %v", e.Attrs)
	}
}

// ST-1271, ST-1279: only a canary of another customer delivered to a user the gate or the login proved is an alert.
// To an unverified user (a session from before a restart, a made-up cookie) it may be the customer's own data.
func TestEgressAlertOnlyForAVerifiedUser(t *testing.T) {
	for identity, want := range map[string]telemetry.Severity{"verified": telemetry.Alert, "unverified": telemetry.Warning, "none": telemetry.Warning} {
		_, e, ok := cleanOCSF(t, egressLine(t, "cross_account", "would_block", identity))
		if !ok || e.Severity != want {
			t.Errorf("%s: %v, want %v", identity, e.Severity, want)
		}
	}
}
