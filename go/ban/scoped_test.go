// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

var ctfHosts = []string{"ctf-b.example.com", "ctf-a.example.com"}

func newHostsFake() (*fakeCF, func(), *Client) {
	f, srv, c := newFake()
	c.Hosts = ctfHosts
	return f, srv.Close, c
}

// ours returns the custom rules of the integration in the fake entrypoint.
func ours(f *fakeCF) []map[string]any {
	var out []map[string]any
	for _, x := range f.waf.rules {
		if strings.HasPrefix(x["description"].(string), NotePrefix) {
			out = append(out, x)
		}
	}
	return out
}

// BK-BAN33, BK-BAN37, ST-1253: in the hosts scope a ban is one custom rule limited to the names, created with the entrypoint
// when the zone has none; banning again adds nothing; a second address joins the same rule; unbans take each out and
// delete the empty rule. No IP Access rule is created and the admin's own rule is never touched.
func TestScopedBanUnban(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	a, b := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.20")
	if err := c.Ban(ctx, a, "block", "possessio-edge"); err != nil {
		t.Fatal(err)
	}
	want := `(ip.src in {203.0.113.7} and http.host in {"ctf-a.example.com" "ctf-b.example.com"})`
	if r := ours(f); len(r) != 1 || r[0]["expression"] != want || r[0]["action"] != "block" || r[0]["description"] != "possessio-ban:possessio-edge" {
		t.Fatalf("rule: %v", f.waf.rules)
	}
	admin := f.addWAFRule("block", `(http.request.uri.path eq "/wp-login.php")`, "admin rule", true, time.Now())
	for i := 0; i < 2; i++ {
		if err := c.Ban(ctx, a, "block", "possessio-edge"); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Ban(ctx, b, "block", "possessio-edge"); err != nil {
		t.Fatal(err)
	}
	r := ours(f)
	if len(r) != 1 || f.waf.creates != 1 || r[0]["expression"] != `(ip.src in {203.0.113.7 198.51.100.20} and http.host in {"ctf-a.example.com" "ctf-b.example.com"})` {
		t.Fatalf("a ban again must not duplicate, a second address joins the rule: creates=%d %v", f.waf.creates, r)
	}
	if len(f.rules) != 0 {
		t.Fatalf("hosts scope must not create IP Access rules: %v", f.rules)
	}
	if n, err := c.Unban(ctx, a, "possessio-edge"); err != nil || n != 1 {
		t.Fatalf("unban: %d %v", n, err)
	}
	if r := ours(f); len(r) != 1 || strings.Contains(r[0]["expression"].(string), "203.0.113.7") {
		t.Fatalf("after the first unban: %v", r)
	}
	if n, err := c.Unban(ctx, b, "possessio-edge"); err != nil || n != 1 {
		t.Fatalf("unban: %d %v", n, err)
	}
	if len(ours(f)) != 0 || f.wafRule(admin) == nil || f.wafRule(admin)["expression"] != `(http.request.uri.path eq "/wp-login.php")` {
		t.Fatalf("the empty rule goes, the admin's rule stays: %v", f.waf.rules)
	}
	if n, err := c.Unban(ctx, b, "possessio-edge"); err != nil || n != 0 {
		t.Fatalf("second unban: %d %v", n, err)
	}
	// the decoy jail keeps its challenge, in its own rule
	if err := c.Ban(ctx, a, TrapMode, TrapJail); err != nil {
		t.Fatal(err)
	}
	if r := ours(f); len(r) != 1 || r[0]["action"] != "managed_challenge" || r[0]["description"] != Note(TrapJail) {
		t.Fatalf("trap rule: %v", r)
	}
}

// BK-BAN35: IPv6 bans its /64 in the hosts scope; another address of the same /64 is already banned; unbanning
// either takes the /64 out. A /64 that would cover a spared address shrinks to the address.
func TestScopedIPv6Slash64(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	a, b := netip.MustParseAddr("2001:db8:1:2::7"), netip.MustParseAddr("2001:db8:1:2:aaaa::99")
	if err := c.Ban(ctx, a, "block", "j1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Ban(ctx, b, "block", "j1"); err != nil {
		t.Fatal(err)
	}
	if r := ours(f); len(r) != 1 || !strings.HasPrefix(r[0]["expression"].(string), "(ip.src in {2001:db8:1:2::/64} and") {
		t.Fatalf("want one /64: %v", r)
	}
	if n, err := c.Unban(ctx, b, "j1"); err != nil || n != 1 || len(ours(f)) != 0 {
		t.Fatalf("unban of another address of the /64: %d %v %v", n, err, f.waf.rules)
	}
	c.Spared = []netip.Prefix{netip.MustParsePrefix("2001:db8:1:2::5/128")}
	if err := c.Ban(ctx, a, "block", "j1"); err != nil {
		t.Fatal(err)
	}
	if r := ours(f); len(r) != 1 || !strings.HasPrefix(r[0]["expression"].(string), "(ip.src in {2001:db8:1:2::7} and") {
		t.Fatalf("a /64 over a spared address must shrink to the address: %v", r)
	}
	if p := BanPrefix(netip.MustParseAddr("::ffff:203.0.113.9"), nil); p.String() != "203.0.113.9/32" {
		t.Fatalf("mapped IPv4: %v", p)
	}
}

// BK-BAN36, ST-1255: no room for a custom rule (the plan's limit here) falls back to the IP Access rule of the zone,
// says so, and reconciliation moves the address to a custom rule once there is room.
func TestScopedPlanLimitFallsBackToZone(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	f.waf.limit = 20 // Pro
	for i := 0; i < 20; i++ {
		f.addWAFRule("block", fmt.Sprintf(`(http.request.uri.path eq "/x%d")`, i), "admin", true, time.Now())
	}
	a := netip.MustParseAddr("203.0.113.7")
	err := c.Ban(ctx, a, "block", "possessio-edge")
	if !errors.Is(err, ErrZoneFallback) {
		t.Fatalf("want the zone fallback, got %v", err)
	}
	if len(f.rules) != 1 || f.rules[0]["notes"] != Note("possessio-edge") || len(ours(f)) != 0 {
		t.Fatalf("fallback rule: %v / %v", f.rules, ours(f))
	}
	// a ban again while full stays a single IP Access rule
	f.dupError = true
	if err := c.Ban(ctx, a, "block", "possessio-edge"); !errors.Is(err, ErrZoneFallback) || len(f.rules) != 1 {
		t.Fatalf("second ban while full: %v %v", err, f.rules)
	}
	rep, err := c.Sync(ctx, "possessio-edge", "block", []netip.Addr{a}, time.Now())
	if err != nil || rep.Zone != 1 {
		t.Fatalf("still full: %+v %v", rep, err)
	}
	f.waf.rules = f.waf.rules[1:] // the admin frees one rule
	rep, err = c.Sync(ctx, "possessio-edge", "block", []netip.Addr{a}, time.Now())
	if err != nil || rep.Added != 1 || rep.Zone != 0 {
		t.Fatalf("room again: %+v %v", rep, err)
	}
	if len(f.rules) != 0 || len(ours(f)) != 1 {
		t.Fatalf("the address must move to the custom rule: %v / %v", f.rules, ours(f))
	}
	if n, err := c.Unban(ctx, a, "possessio-edge"); err != nil || n != 1 || len(ours(f)) != 0 {
		t.Fatalf("unban: %d %v", n, err)
	}
}

// BK-BAN36: a token without Zone WAF · Edit (403 on the custom rule) still blocks, on the whole zone, and says so;
// an invalid token (401) is an error.
func TestScopedForbiddenFallsBackToZone(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	f.waf.deny = 403
	if err := c.Ban(ctx, netip.MustParseAddr("203.0.113.7"), "block", "j1"); !errors.Is(err, ErrZoneFallback) || len(f.rules) != 1 {
		t.Fatalf("403: %v %v", err, f.rules)
	}
	f.waf.deny = 401
	if err := c.Ban(ctx, netip.MustParseAddr("203.0.113.8"), "block", "j1"); err == nil || errors.Is(err, ErrZoneFallback) || len(f.rules) != 1 {
		t.Fatalf("401 must fail: %v %v", err, f.rules)
	}
}

// BK-BAN36: rules stay under Cloudflare's expression limit and the integration under MaxScopedRules; past both, the
// rest goes to the zone.
func TestScopedExpressionAndRuleCap(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	f.waf.limit = 1000
	var hosts []string
	for i := 0; len(hostsClause(append(hosts, fmt.Sprintf("app%02d.ctf-scenario-with-a-really-long-descriptive-name.example.com", i)))) <= maxHostsClause && i < 32; i++ {
		hosts = append(hosts, fmt.Sprintf("app%02d.ctf-scenario-with-a-really-long-descriptive-name.example.com", i))
	}
	c.Hosts = hosts
	if err := CheckHosts(hosts); err != nil {
		t.Fatal(err)
	}
	var banned []netip.Addr
	for i := 0; i < 3000; i++ {
		banned = append(banned, netip.AddrFrom4([4]byte{198, 18, byte(i / 250), byte(1 + i%250)}))
	}
	rep, err := c.Sync(ctx, "j1", "block", banned, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := ours(f)
	if len(r) != MaxScopedRules {
		t.Fatalf("want %d rules, got %d", MaxScopedRules, len(r))
	}
	placed := 0
	for _, x := range r {
		e := x["expression"].(string)
		if len(e) > MaxExpression {
			t.Fatalf("expression of %d characters", len(e))
		}
		ps, hs, ok := parseExpression(e)
		if !ok || !sameHosts(hs, hosts) {
			t.Fatalf("rule not in our form: %s", e)
		}
		placed += len(ps)
	}
	if placed != rep.Added || rep.Added+rep.Zone != len(banned) || rep.Zone == 0 || len(f.rules) != rep.Zone {
		t.Fatalf("placed %d, report %+v, IP Access rules %d", placed, rep, len(f.rules))
	}
	// BK-BAN39: one more name no longer fits one host clause; the set is split into two groups instead of refused.
	more := append(slices.Clone(hosts), "one-more-name-that-does-not-fit-in-the-host-clause.example.com")
	if len(hosts) == 32 || CheckHosts(more) != nil || len(hostGroups(more)) != 2 {
		t.Fatalf("a host set past one clause must split into two groups: %v", CheckHosts(more))
	}
}

// BK-BAN34, ST-1254: host names are lower-case LDH names only; nothing can close the string or the set of the expression.
// A rule of ours edited by hand (not in our form) is never rewritten: a ban opens a new rule, an unban leaves it.
func TestScopedHostValidationAndInjection(t *testing.T) {
	for _, h := range []string{`a.example.com" or true or "`, "a.example.com}", "a b.example.com", "A.example.com", "*.example.com",
		"a.example.com:443", `a\.example.com`, "a..example.com", "-a.example.com", "localhost", "", strings.Repeat("a", 64) + ".example.com",
		"a.example.com)", "a.example.com,"} {
		if CheckHosts([]string{h}) == nil {
			t.Errorf("host %q accepted", h)
		}
		env := "POSSESSIO_BAN_EDGE=on\nPOSSESSIO_BAN_CF=on\nPOSSESSIO_BAN_CF_ZONE=" + testZone + "\nPOSSESSIO_BAN_CF_SCOPE=hosts\nPOSSESSIO_BAN_CF_HOSTS=" + h + "\n"
		if _, err := ParseEnv(env); err == nil {
			t.Errorf("ban.env with host %q accepted", h)
		}
	}
	for _, bad := range [][]string{nil, {"a.example.com", "a.example.com"}} {
		if CheckHosts(bad) == nil {
			t.Errorf("hosts %v accepted", bad)
		}
	}
	if CheckHosts(ctfHosts) != nil {
		t.Fatal("good hosts refused")
	}
	for _, e := range []string{
		`(ip.src in {203.0.113.7} and http.host in {"ctf-a.example.com"}) or (ip.src ne 0.0.0.0)`,
		`(ip.src in {203.0.113.7} and http.host in {"ctf-b.example.com" "ctf-a.example.com"})`, // not sorted
		`(ip.src in {203.0.113.0/24} and http.host in {"ctf-a.example.com"})`,                  // IPv4 range
		`(ip.src in {2001:db8::/48} and http.host in {"ctf-a.example.com"})`,                   // not a /64
		`(ip.src in {203.0.113.7 203.0.113.7} and http.host in {"ctf-a.example.com"})`,         // repeated
		`(ip.src in {203.0.113.7} and http.host in {"CTF-A.example.com"})`,
	} {
		if _, _, ok := parseExpression(e); ok {
			t.Errorf("expression %q read as ours", e)
		}
	}
	f, done, c := newHostsFake()
	defer done()
	edited := f.addWAFRule("block", `(ip.src in {203.0.113.7} and http.host in {"ctf-a.example.com"}) or (ip.src ne 0.0.0.0)`, Note("j1"), true, time.Now())
	a := netip.MustParseAddr("198.51.100.1")
	if err := c.Ban(ctx, a, "block", "j1"); err != nil {
		t.Fatal(err)
	}
	if len(ours(f)) != 2 || !strings.HasSuffix(f.wafRule(edited)["expression"].(string), "or (ip.src ne 0.0.0.0)") {
		t.Fatalf("a rule edited by hand must not be rewritten: %v", f.waf.rules)
	}
	if _, err := c.Unban(ctx, netip.MustParseAddr("203.0.113.7"), "j1"); err != nil || f.wafRule(edited) == nil {
		t.Fatalf("unban must leave the edited rule: %v", err)
	}
}

// BK-BAN37: disabling a rule of the integration at Cloudflare stops its blocking without a deploy; the integration
// keeps writing addresses into it and never enables it again.
func TestScopedDisabledRuleStaysDisabled(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	id := f.addWAFRule("block", Expression([]netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}, ctfHosts), Note("j1"), false, time.Now())
	if err := c.Ban(ctx, netip.MustParseAddr("198.51.100.1"), "block", "j1"); err != nil {
		t.Fatal(err)
	}
	r := f.wafRule(id)
	if len(ours(f)) != 1 || r["enabled"] != false || !strings.Contains(r["expression"].(string), "198.51.100.1") {
		t.Fatalf("disabled rule: %v", f.waf.rules)
	}
}

// BK-BAN10, BK-BAN33: reconciliation in the hosts scope removes orphans older than MinAge, rewrites a rule whose host
// names changed, moves a ban from before the scope changed (IP Access rule) into the custom rule, and leaves other
// jails alone.
func TestScopedSync(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	old := time.Now().Add(-time.Hour)
	keep, orphan := netip.MustParsePrefix("203.0.113.1/32"), netip.MustParsePrefix("203.0.113.2/32")
	id := f.addWAFRule("block", Expression([]netip.Prefix{keep, orphan}, []string{"old.example.com"}), Note("j1"), true, old)
	young := f.addWAFRule("block", Expression([]netip.Prefix{netip.MustParsePrefix("203.0.113.3/32")}, ctfHosts), Note("j1"), true, time.Now())
	other := f.addWAFRule("block", Expression([]netip.Prefix{netip.MustParsePrefix("203.0.113.4/32")}, ctfHosts), Note("j2"), true, old)
	f.addRule("203.0.113.9", "block", Note("j1"), old)  // zone ban from before: moves
	f.addRule("203.0.113.10", "block", Note("j1"), old) // zone ban no longer banned: removed
	banned := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.9")}
	rep, err := c.Sync(ctx, "j1", "block", banned, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rep != (SyncReport{Kept: 1, Added: 1, Removed: 2, Young: 1}) {
		t.Fatalf("report %+v", rep)
	}
	ps, hs, ok := parseExpression(f.wafRule(id)["expression"].(string))
	if !ok || !sameHosts(hs, ctfHosts) || len(ps) != 2 || ps[0] != keep || ps[1].String() != "203.0.113.9/32" {
		t.Fatalf("rule after sync: %v", f.wafRule(id))
	}
	if f.wafRule(young) == nil || f.wafRule(other)["expression"] != Expression([]netip.Prefix{netip.MustParsePrefix("203.0.113.4/32")}, ctfHosts) {
		t.Fatal("young rule and other jail must stay")
	}
	if len(f.rules) != 0 {
		t.Fatalf("IP Access rules of the jail must go: %v", f.rules)
	}
	n, err := c.PurgeScoped(ctx, "j1")
	if err != nil || n != 2 || len(ours(f)) != 1 {
		t.Fatalf("purge j1: %d %v %v", n, err, ours(f))
	}
}

// BK-BAN33, BK-BAN38, ST-1253: the zone scope is what it was: IP Access rules only, no request to the rulesets API. A ban.env written
// before the scope existed stays on the zone and the helper says so; a new ban.env limits the ban to host names.
func TestZoneScopeUnchanged(t *testing.T) {
	f, srv, c := newFake()
	defer srv.Close()
	a := netip.MustParseAddr("2001:db8:1:2::7")
	if err := c.Ban(ctx, a, "block", "j1"); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 1 || f.rules[0]["configuration"].(map[string]any)["value"] != "2001:db8:1:2::7" {
		t.Fatalf("zone scope bans the exact address with an IP Access rule: %v", f.rules)
	}
	if _, err := c.Unban(ctx, a, "j1"); err != nil || len(f.rules) != 0 {
		t.Fatalf("unban: %v", err)
	}
	if _, err := c.Sync(ctx, "j1", "block", []netip.Addr{a}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.requests {
		if strings.Contains(r, "/rulesets") {
			t.Fatalf("zone scope called the rulesets API: %s", r)
		}
	}
	s, err := ParseEnv(goodEnv)
	if err != nil || s.Scope != ScopeZone || !s.ScopeImplicit || !strings.Contains(s.ScopeNote(), "as before") {
		t.Fatalf("old ban.env: %v %+v %q", err, s, s.ScopeNote())
	}
	if !strings.Contains(s.RenderEnv(), "POSSESSIO_BAN_CF_SCOPE=zone\n") || strings.Contains(s.RenderEnv(), "CF_HOSTS") {
		t.Fatalf("a rendered ban.env says the scope: %s", s.RenderEnv())
	}
	if Defaults().Scope != ScopeHosts {
		t.Fatal("a new ban.env limits the ban to host names")
	}
	h, err := ParseEnv(goodEnv + "POSSESSIO_BAN_CF_SCOPE=hosts\nPOSSESSIO_BAN_CF_HOSTS=ctf-b.example.com,ctf-a.example.com\n")
	if err != nil || h.Scope != ScopeHosts || h.ScopeImplicit || len(h.CFHosts) != 2 {
		t.Fatalf("hosts ban.env: %v %+v", err, h)
	}
	if back, err := ParseEnv(h.RenderEnv()); err != nil || back.RenderEnv() != h.RenderEnv() {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"POSSESSIO_BAN_CF_SCOPE=hosts\n", "POSSESSIO_BAN_CF_SCOPE=zone\nPOSSESSIO_BAN_CF_HOSTS=a.example.com\n", "POSSESSIO_BAN_CF_SCOPE=world\n"} {
		if _, err := ParseEnv(goodEnv + bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// hosts scope verify also reads the custom rules (404 without the entrypoint is fine)
	c.Hosts = ctfHosts
	if err := c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}
