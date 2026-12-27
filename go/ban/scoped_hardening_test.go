// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Names that must never reach a rule expression: they close the string or the set, add a clause, or are not the
// A-label form Cloudflare compares http.host with (unicode, IDN in U-label form, look-alike letters, control bytes).
var badHosts = []string{
	`a.example.com" or true or "`, `a.example.com"`, `a\.example.com`, `a.example.com\`, "a.example.com)", "(a.example.com",
	"a.example.com} or {", "a.example.com or ip.src ne 0.0.0.0", "a.example.com ", " a.example.com", "a\texample.com",
	"a.example.com\n", "a.example.com\x00", "a.example.com\r\n", "bücher.example.com", "xn--bcher-kva.example.com\u200b",
	"\u0430.example.com", "a\u3002example.com", "a\uff0eexample.com", "例え.テスト", "a.example.com.", "A.EXAMPLE.COM",
}

// writes lists the requests that change something at Cloudflare.
func writes(f *fakeCF) []string {
	var out []string
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET ") {
			out = append(out, r)
		}
	}
	return out
}

// BK-BAN34, ST-1254: a host name outside the DNS form is refused before any expression is written, on every path that
// writes one: ban, unban (which rewrites the rule without the address) and sync. The check lives where the expression
// is written, so a Client whose Hosts did not come through ParseEnv cannot inject either. IDN goes in A-label form.
func TestScopedRefusesBadHostBeforeWriting(t *testing.T) {
	for _, h := range badHosts {
		if CheckHosts([]string{h}) == nil {
			t.Errorf("host %q accepted", h)
		}
	}
	if err := CheckHosts([]string{"xn--bcher-kva.example.com", "ctf-a.example.com"}); err != nil {
		t.Fatalf("IDN in A-label form refused: %v", err)
	}
	a := netip.MustParseAddr("203.0.113.7")
	for _, h := range badHosts {
		f, done, c := newHostsFake()
		id := f.addWAFRule("block", Expression([]netip.Prefix{netip.PrefixFrom(a, 32), netip.MustParsePrefix("198.51.100.1/32")}, ctfHosts),
			Note("j1"), true, time.Now().Add(-time.Hour))
		before := f.wafRule(id)["expression"]
		c.Hosts = []string{"ctf-a.example.com", h}
		if err := c.Ban(ctx, netip.MustParseAddr("192.0.2.99"), "block", "j1"); err == nil || errors.Is(err, ErrZoneFallback) {
			t.Errorf("ban with host %q: %v", h, err)
		}
		if _, err := c.Unban(ctx, a, "j1"); err == nil {
			t.Errorf("unban with host %q accepted", h)
		}
		if _, err := c.Sync(ctx, "j1", "block", []netip.Addr{a}, time.Now()); err == nil {
			t.Errorf("sync with host %q accepted", h)
		}
		if w := writes(f); len(w) != 0 || f.wafRule(id)["expression"] != before {
			t.Errorf("host %q: writes %v, rule %v", h, w, f.wafRule(id))
		}
		done()
	}
	// the body check alone, without CheckHosts in front: putRule and createRule refuse too
	f, done, c := newHostsFake()
	defer done()
	c.Hosts = []string{`a.example.com" or true or "`}
	if err := c.createRule(ctx, "", []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}, c.Hosts, "block", "j1"); err == nil {
		t.Fatal("createRule wrote a bad host")
	}
	c.Hosts = ctfHosts
	if err := c.createRule(ctx, "", []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}, []string{`a.example.com" or true or "`}, "block", "j1"); err == nil {
		t.Fatal("createRule wrote a bad host of a group")
	}
	if err := c.createRule(ctx, "", []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, c.Hosts, "block", "j1"); err == nil {
		t.Fatal("createRule wrote an IPv4 range")
	}
	if err := c.createRule(ctx, "", []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}, c.Hosts, "log", "j1"); err == nil {
		t.Fatal("createRule wrote an unknown action")
	}
	if w := writes(f); len(w) != 0 {
		t.Fatalf("writes: %v", w)
	}
}

// BK-BAN34: an IDN top-level domain in A-label form is a DNS name like any other (the U-label form stays refused);
// the A-label form still cannot end in a hyphen nor be the bare prefix.
func TestScopedHostIDNTopLevel(t *testing.T) {
	for _, h := range []string{"loja.xn--p1ai", "a.b.xn--fiqs8s", "xn--bcher-kva.xn--p1ai"} {
		if err := CheckHosts([]string{h}); err != nil {
			t.Errorf("host %q refused: %v", h, err)
		}
	}
	for _, h := range []string{"loja.xn--", "loja.xn--p1ai-", "loja.рф", "loja.xn--p1ai.", `loja.xn--p1ai"`} {
		if CheckHosts([]string{h}) == nil {
			t.Errorf("host %q accepted", h)
		}
	}
}

// BK-BAN36, ST-1255: the ban never reaches neither rule in silence. Every failure of the custom rule path that the IP
// Access rule may not share falls back to the zone and carries its reason: 403 reading the entrypoint (a token
// without Zone WAF), 429 and 5xx after the retries, an answer that is not JSON or not a ruleset, the plan's limit and
// the integration's cap of 10 rules. 401 and a zone that fails too are errors, never a success.
func TestScopedFallbackOnEveryFailure(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.7")
	cases := []struct {
		name string
		set  func(f *fakeCF)
		why  string
	}{
		{"403 reading the entrypoint", func(f *fakeCF) { f.waf.failRead = []int{403} }, "403"},
		{"429 reading, after retries", func(f *fakeCF) { f.waf.failRead = []int{429, 429, 429} }, "429"},
		{"503 writing, after retries", func(f *fakeCF) { f.waf.failWrite = []int{503, 503, 503} }, "503"},
		{"429 writing, after retries", func(f *fakeCF) { f.waf.failWrite = []int{429, 429, 429} }, "429"},
		{"answer not JSON", func(f *fakeCF) { f.waf.garble = 1 }, "not strict JSON"},
		{"answer not a ruleset", func(f *fakeCF) { f.waf.notRuleset = true }, "not a ruleset"},
		{"plan limit", func(f *fakeCF) {
			f.waf.limit = 5
			for i := 0; i < 5; i++ {
				f.addWAFRule("block", `(http.request.uri.path eq "/x")`, "admin", true, time.Now())
			}
		}, "20090"},
		{"cap of 10 rules", func(f *fakeCF) {
			for i := 0; i < 10; i++ {
				f.addWAFRule("block", `(ip.src in {198.51.100.1} and http.host in {"other.example.com"})`, Note("j2"), true, time.Now())
			}
		}, "10 custom rules"},
	}
	for _, tc := range cases {
		f, done, c := newHostsFake()
		tc.set(f)
		err := c.Ban(ctx, a, "block", "j1")
		if !errors.Is(err, ErrZoneFallback) || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: want the zone fallback with %q, got %v", tc.name, tc.why, err)
		}
		if len(f.rules) != 1 || f.rules[0]["notes"] != Note("j1") || len(ours(f)) != 0 && tc.name != "cap of 10 rules" {
			t.Errorf("%s: IP Access %v, custom %v", tc.name, f.rules, ours(f))
		}
		done()
	}
	// 401: the token is invalid for every API, so the zone would refuse too; an error, no rule
	f, done, c := newHostsFake()
	f.waf.failRead = []int{401}
	if err := c.Ban(ctx, a, "block", "j1"); err == nil || errors.Is(err, ErrZoneFallback) || len(f.rules) != 0 {
		t.Errorf("401 must fail with no rule: %v %v", err, f.rules)
	}
	done()
	f, done, c = newHostsFake()
	f.fail = []int{429, 429, 429, 429, 429, 429} // the rulesets API and the IP Access rules both rate limited
	if err := c.Ban(ctx, a, "block", "j1"); err == nil || errors.Is(err, ErrZoneFallback) || !strings.Contains(err.Error(), "429") {
		t.Errorf("both limited must fail: %v", err)
	}
	done()
}

// BK-BAN10, BK-BAN36: a reconciliation whose custom rules cannot be read bans every address on the whole zone and
// says how many and why; once they are readable again, the next one moves them back and removes the IP Access rules.
func TestScopedSyncFallsBackWhenUnreadable(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	banned := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8:1:2::7")}
	f.waf.failRead = []int{403}
	rep, err := c.Sync(ctx, "j1", "block", banned, time.Now())
	if err != nil || rep.Zone != 2 || !strings.Contains(rep.Why, "403") || len(f.rules) != 2 {
		t.Fatalf("unreadable: %+v %v %v", rep, err, f.rules)
	}
	if w := writes(f); len(w) != 2 || strings.Contains(strings.Join(w, " "), "rulesets") {
		t.Fatalf("only IP Access rules are written: %v", w)
	}
	rep, err = c.Sync(ctx, "j1", "block", banned, time.Now())
	if err != nil || rep.Zone != 0 || rep.Why != "" || rep.Added != 2 || len(f.rules) != 0 || len(ours(f)) != 1 {
		t.Fatalf("readable again: %+v %v %v %v", rep, err, f.rules, ours(f))
	}
	// no room on the second run: the report says why too
	f.waf.rules, f.waf.limit = nil, 1
	f.addWAFRule("block", `(http.request.uri.path eq "/x")`, "admin", true, time.Now())
	rep, err = c.Sync(ctx, "j1", "block", banned, time.Now())
	if err != nil || rep.Zone != 2 || !strings.Contains(rep.Why, "20090") {
		t.Fatalf("no room: %+v %v", rep, err)
	}
}

// BK-BAN09, BK-BAN33: an unban in the hosts scope removes both forms: the address from every custom rule of the jail
// (each mode) and the IP Access rule of the jail for it, a fallback or a ban from before the scope changed. A custom
// rule that fails does not keep the IP Access rule, nor the other custom rules, in place; the error says so.
func TestScopedUnbanRemovesBothForms(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	a := netip.MustParseAddr("203.0.113.7")
	old := time.Now().Add(-48 * time.Hour)
	f.addRule("203.0.113.7", "block", Note("j1"), old) // zone ban from before the scope changed
	f.addRule("203.0.113.7", "block", Note("j2"), old) // another jail: stays
	blk := f.addWAFRule("block", Expression([]netip.Prefix{netip.PrefixFrom(a, 32), netip.MustParsePrefix("198.51.100.1/32")}, ctfHosts), Note("j1"), true, old)
	chl := f.addWAFRule("managed_challenge", Expression([]netip.Prefix{netip.PrefixFrom(a, 32)}, ctfHosts), Note("j1"), true, old)
	n, err := c.Unban(ctx, a, "j1")
	if err != nil || n != 3 {
		t.Fatalf("unban: %d %v", n, err)
	}
	if len(f.rules) != 1 || f.rules[0]["notes"] != Note("j2") || f.wafRule(chl) != nil ||
		strings.Contains(f.wafRule(blk)["expression"].(string), "203.0.113.7") {
		t.Fatalf("left: IP Access %v, custom %v", f.rules, ours(f))
	}
	// a fallback ban (no room) is undone by the unban
	f.waf.deny = 403
	if err := c.Ban(ctx, a, "block", "j1"); !errors.Is(err, ErrZoneFallback) {
		t.Fatal(err)
	}
	f.waf.deny = 0
	if n, err := c.Unban(ctx, a, "j1"); err != nil || n != 1 || len(f.rules) != 1 {
		t.Fatalf("unban of a fallback: %d %v %v", n, err, f.rules)
	}
	// the custom rules unreadable: the IP Access rule still goes, and the unban reports the failure
	f.addRule("203.0.113.7", "block", Note("j1"), old)
	f.waf.failRead = []int{403}
	if n, err := c.Unban(ctx, a, "j1"); err == nil || n != 1 || len(f.rules) != 1 {
		t.Fatalf("unreadable custom rules: %d %v %v", n, err, f.rules)
	}
	// one custom rule refuses the rewrite: the other one still loses the address
	other := f.addWAFRule("managed_challenge", Expression([]netip.Prefix{netip.PrefixFrom(a, 32), netip.MustParsePrefix("198.51.100.2/32")}, ctfHosts), Note("j1"), true, old)
	blkExpr := Expression([]netip.Prefix{netip.PrefixFrom(a, 32), netip.MustParsePrefix("198.51.100.1/32")}, ctfHosts)
	f.wafRule(blk)["expression"] = blkExpr
	f.waf.failWrite = []int{503, 503, 503}
	if _, err := c.Unban(ctx, a, "j1"); err == nil {
		t.Fatal("a failed rewrite must be reported")
	}
	if strings.Contains(f.wafRule(other)["expression"].(string), "203.0.113.7") && strings.Contains(f.wafRule(blk)["expression"].(string), "203.0.113.7") {
		t.Fatalf("one failing rule kept the address in both: %v", ours(f))
	}
}

// BK-BAN03, ST-603: in the hosts scope the client only calls what the documented token allows: the token check (no
// permission), the IP Access rules of the zone (Zone · Firewall Services · Edit) and the custom rules of the
// zone's http_request_firewall_custom entrypoint (Zone · Zone WAF · Edit). Never an account endpoint, another
// zone, another phase, nor PUT, which would replace the admin's rules.
func TestScopedCallsOnlyTheTokenScope(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	z := "/zones/" + testZone
	allowed := []*regexp.Regexp{
		regexp.MustCompile(`^GET /user/tokens/verify$`),
		regexp.MustCompile(`^(GET|POST) ` + z + `/firewall/access_rules/rules(\?[^/]*)?$`),
		regexp.MustCompile(`^DELETE ` + z + `/firewall/access_rules/rules/[0-9a-f]{32}$`),
		regexp.MustCompile(`^GET ` + z + `/rulesets/phases/http_request_firewall_custom/entrypoint$`),
		regexp.MustCompile(`^POST ` + z + `/rulesets$`),
		regexp.MustCompile(`^POST ` + z + `/rulesets/[0-9a-f]{32}/rules$`),
		regexp.MustCompile(`^(PATCH|DELETE) ` + z + `/rulesets/[0-9a-f]{32}/rules/[0-9a-f]{32}$`),
	}
	a, b := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8:1:2::9")
	f.addRule("198.51.100.3", "block", Note("j1"), time.Now().Add(-time.Hour))
	steps := []func() error{
		func() error { return c.Verify(ctx) },
		func() error { return c.Ban(ctx, a, "block", "j1") },
		func() error { return c.Ban(ctx, b, "managed_challenge", "j1") },
		func() error { _, err := c.ScopedRules(ctx, "j1"); return err },
		func() error {
			_, err := c.Sync(ctx, "j1", "block", []netip.Addr{a, netip.MustParseAddr("198.51.100.4")}, time.Now())
			return err
		},
		func() error { _, err := c.Unban(ctx, a, "j1"); return err },
		func() error {
			f.waf.deny = 403
			err := c.Ban(ctx, a, "block", "j1")
			f.waf.deny = 0
			return ignoreFallback(err)
		},
		func() error { _, err := c.PurgeScoped(ctx, ""); return err },
	}
	for i, s := range steps {
		if err := s(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	seen := map[string]bool{}
	for _, r := range f.requests {
		ok := false
		for _, re := range allowed {
			if re.MatchString(r) {
				ok, seen[re.String()] = true, true
			}
		}
		if !ok {
			t.Errorf("request outside the token scope: %s", r)
		}
	}
	if len(seen) != len(allowed) {
		t.Errorf("every allowed call should be exercised: %d of %d", len(seen), len(allowed))
	}
}

func ignoreFallback(err error) error {
	if errors.Is(err, ErrZoneFallback) {
		return nil
	}
	return err
}
