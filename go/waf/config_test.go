// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func directives(t *testing.T, c Config) []string {
	t.Helper()
	out, err := c.Directives()
	if err != nil {
		t.Fatalf("Directives: %v", err)
	}
	return out
}

func has(ds []string, want string) bool {
	for _, d := range ds {
		if d == want {
			return true
		}
	}
	return false
}

func TestMonitorIsDetectionOnlyAndEnforceIsOn(t *testing.T) {
	m := directives(t, Default(ModeMonitor))
	if !has(m, "SecRuleEngine DetectionOnly") || has(m, "SecRuleEngine On") {
		t.Fatalf("monitor must be DetectionOnly: %v", m)
	}
	e := directives(t, Default(ModeEnforce))
	if !has(e, "SecRuleEngine On") || has(e, "SecRuleEngine DetectionOnly") {
		t.Fatalf("enforce must be On: %v", e)
	}
}

func TestEngineLineComesAfterRecommendedConf(t *testing.T) {
	// coraza.conf-recommended sets DetectionOnly; a later line must win.
	ds := directives(t, Default(ModeEnforce))
	rec, eng := -1, -1
	for i, d := range ds {
		if d == "Include @coraza.conf-recommended" {
			rec = i
		}
		if d == "SecRuleEngine On" {
			eng = i
		}
	}
	if rec < 0 || eng < rec {
		t.Fatalf("engine line must follow the recommended conf: %v", ds)
	}
}

func TestBodyIsInspectedAndOversizeRefused(t *testing.T) {
	ds := directives(t, Default(ModeEnforce))
	for _, want := range []string{
		"SecRequestBodyAccess On",
		"SecRequestBodyLimit 65537", // 64 KiB inspected; Coraza refuses at its limit, Inspect above 64 KiB
		"SecRequestBodyInMemoryLimit 65537",
		"SecRequestBodyLimitAction Reject",
		"SecResponseBodyAccess Off",
	} {
		if !has(ds, want) {
			t.Fatalf("missing %q in %v", want, ds)
		}
	}
}

func TestNoAuditOrDebugLogWithRequestValues(t *testing.T) {
	ds := directives(t, Default(ModeEnforce))
	if !has(ds, "SecAuditEngine Off") || !has(ds, "SecDebugLogLevel 0") {
		t.Fatalf("audit and debug logs must be off (they carry request values): %v", ds)
	}
}

func TestParanoiaAndThresholdAreSetAfterCRSSetup(t *testing.T) {
	ds := directives(t, Default(ModeEnforce))
	joined := strings.Join(ds, "\n")
	setup := strings.Index(joined, "Include @crs-setup.conf.example")
	pl := strings.Index(joined, "tx.blocking_paranoia_level=1")
	th := strings.Index(joined, "tx.inbound_anomaly_score_threshold=5")
	crs := strings.Index(joined, "Include @owasp_crs/*.conf")
	if setup < 0 || pl < setup || th < setup || crs < pl || crs < th {
		t.Fatalf("order must be setup, paranoia and threshold, CRS:\n%s", joined)
	}
}

func TestProofHeadersAreExcludedFromCRS(t *testing.T) {
	// DPoP proofs, bearer tokens, XFCC and Possessio signatures are base64url and JWS; CRS flags them as noise.
	// The gate verifies them cryptographically, so CRS does not read them (BK-WAF14).
	ds := directives(t, Default(ModeEnforce))
	last := ds[len(ds)-1]
	if !strings.HasPrefix(last, `SecRuleUpdateTargetByTag "OWASP_CRS" "`) || ds[len(ds)-2] != "Include @owasp_crs/*.conf" {
		t.Fatalf("the exclusion must follow the CRS include (it updates loaded rules): %v", ds[len(ds)-2:])
	}
	joined := strings.Join(ds, "\n")
	for _, h := range []string{"authorization", "dpop", "x-forwarded-client-cert", "possessio-signature", "possessio-context", "secure-session-response"} {
		if !strings.Contains(last, "!REQUEST_HEADERS:"+h) {
			t.Fatalf("header %s not excluded:\n%s", h, joined)
		}
	}
	if strings.Contains(joined, "REQUEST_HEADERS:cookie") {
		t.Fatalf("cookies stay inspected")
	}
}

func TestValidateRefusesWeakSettings(t *testing.T) {
	cases := map[string]func(*Config){
		"mode":             func(c *Config) { c.Mode = "off" },
		"paranoia low":     func(c *Config) { c.ParanoiaLevel = 0 },
		"paranoia high":    func(c *Config) { c.ParanoiaLevel = 5 },
		"threshold zero":   func(c *Config) { c.InboundThreshold = 0 },
		"threshold lax":    func(c *Config) { c.InboundThreshold = 21 },
		"body limit zero":  func(c *Config) { c.BodyLimit = 0 },
		"body limit huge":  func(c *Config) { c.BodyLimit = 32 << 20 },
		"header injection": func(c *Config) { c.ExtraExcludedHeaders = []string{"x-a\"\nSecRuleEngine Off"} },
		"cookie excluded":  func(c *Config) { c.ExtraExcludedHeaders = []string{"Cookie"} },
	}
	for name, mut := range cases {
		c := Default(ModeEnforce)
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("%s: expected refusal", name)
		}
		if _, err := c.Directives(); err == nil {
			t.Fatalf("%s: Directives must refuse an invalid config", name)
		}
	}
	if err := Default(ModeMonitor).Validate(); err != nil {
		t.Fatalf("default monitor: %v", err)
	}
}

func TestLocalRuleIDsStayOutsideTheCRSRange(t *testing.T) {
	for _, d := range directives(t, Default(ModeEnforce)) {
		if strings.Contains(d, `"id:9`) {
			t.Fatalf("local rule in the CRS id range: %s", d)
		}
	}
}

// Every local rule id is used once and stays in 18000..18999, so rules added by different changes (body shape,
// Range and short names, and those to come) never collide.
func TestLocalRuleIDsAreUniqueAndInTheLocalRange(t *testing.T) {
	seen := map[string]bool{}
	// The platform engines (BK-WAF47) share the local range with the CRS engine: an id is unique across both.
	all := directives(t, Default(ModeEnforce))
	for _, rules := range platformRules {
		all = append(all, rules...)
	}
	for _, d := range all {
		for _, m := range localID.FindAllStringSubmatch(d, -1) {
			id := m[1]
			if seen[id] {
				t.Fatalf("local rule id %s used twice", id)
			}
			seen[id] = true
			if len(id) != 5 || id[:2] != "18" {
				t.Fatalf("local rule id %s outside 18000..18999", id)
			}
		}
	}
	for _, want := range []int{RuleMultiRange, RuleShortName, RuleRangeHeaders, RuleVBBreakout, RuleLegacyDots, RuleVBBreakoutU} {
		if !seen[strconv.Itoa(want)] {
			t.Fatalf("rule %d not in the directives", want)
		}
	}
	// Ids the Go code decides without a directive (the positive model, BK-PM7) share the same range and never reuse
	// a directive id.
	for _, id := range []int{RulePositive} {
		s := strconv.Itoa(id)
		if seen[s] {
			t.Fatalf("local rule id %s used by a directive and by the Go code", s)
		}
		if id < 18000 || id > 18999 {
			t.Fatalf("local rule id %s outside 18000..18999", s)
		}
		seen[s] = true
	}
}

var localID = regexp.MustCompile(`"id:([0-9]+)[,"]`)

func TestAllowedMethodsDefaultIsTheCRSList(t *testing.T) {
	for _, d := range directives(t, Default(ModeEnforce)) {
		if strings.Contains(d, "tx.allowed_methods") {
			t.Fatalf("default must not touch the CRS method list: %s", d)
		}
	}
}

func TestAllowedMethodsAreSetBeforeTheRules(t *testing.T) {
	c := Default(ModeEnforce)
	c.AllowedMethods = []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE"}
	ds := directives(t, c)
	set, rules := -1, -1
	for i, d := range ds {
		if strings.Contains(d, "id:18003") && strings.Contains(d, "tx.allowed_methods=GET HEAD POST OPTIONS PUT DELETE") {
			set = i
		}
		if d == "Include @owasp_crs/*.conf" {
			rules = i
		}
	}
	if set < 0 || rules < 0 || set > rules {
		t.Fatalf("allowed methods must be set before the CRS rules: %v", ds)
	}
}

func TestAllowedMethodsRefuseInjectionAndWeakening(t *testing.T) {
	for name, ms := range map[string][]string{
		"trace":     {"GET", "TRACE"},
		"connect":   {"GET", "CONNECT"},
		"lowercase": {"get"},
		"injection": {"GET',setvar:tx.inbound_anomaly_score_threshold=10000,'"},
		"space":     {"GET POST"},
		"duplicate": {"GET", "GET"},
		"no get":    {"POST", "PUT"},
	} {
		c := Default(ModeEnforce)
		c.AllowedMethods = ms
		if _, err := c.Directives(); err == nil {
			t.Fatalf("%s: accepted %q", name, ms)
		}
	}
}
