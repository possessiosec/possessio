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

// hostsN is n names of a protected application each, app001.example.com..., the shape the console fills from apps.env.
func hostsN(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("app%03d.example.com", i+1)
	}
	return out
}

// longHostsN is n names of 69 characters: 29 fit one host clause.
func longHostsN(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("app%03d.ctf-scenario-with-a-really-long-descriptive-name.example.com", i+1)
	}
	return out
}

// checkRules reads every rule of ours and checks the expression limits: each expression within MaxExpression, each
// host clause within maxHostsClause, every group of the current names covered once, and returns the addresses held
// by each group.
func checkRules(t *testing.T, f *fakeCF, hosts []string) map[string][]netip.Prefix {
	t.Helper()
	groups := hostGroups(hosts)
	by := map[string][]netip.Prefix{}
	for _, x := range ours(f) {
		e := x["expression"].(string)
		if len(e) > MaxExpression {
			t.Fatalf("expression of %d characters", len(e))
		}
		ps, hs, ok := parseExpression(e)
		if !ok {
			t.Fatalf("rule not in our form: %s", e)
		}
		if len(hostsClause(hs)) > maxHostsClause {
			t.Fatalf("host clause of %d characters", len(hostsClause(hs)))
		}
		gi := groupOf(groups, hs)
		if gi < 0 {
			t.Fatalf("rule for names that are not a group: %v", hs)
		}
		k := hostsClause(hs)
		by[k] = append(by[k], ps...)
	}
	var all []string
	for _, g := range groups {
		all = append(all, g...)
	}
	slices.Sort(all)
	want := slices.Clone(hosts)
	slices.Sort(want)
	if !slices.Equal(all, want) {
		t.Fatalf("groups do not cover the names exactly once")
	}
	return by
}

// BK-BAN39: 1, 32, 33 and 128 short names. Up to about 100 names of this size fit one host clause, so a ban is one
// rule, as before; 128 split into two groups and a ban is two rules, one per group, each within Cloudflare's limits.
// The unban takes the address out of both and counts it once.
func TestScopedHostGroupsByCount(t *testing.T) {
	for _, tc := range []struct {
		n, groups int
	}{{1, 1}, {32, 1}, {33, 1}, {128, 2}} {
		t.Run(fmt.Sprint(tc.n), func(t *testing.T) {
			hosts := hostsN(tc.n)
			if err := CheckHosts(hosts); err != nil {
				t.Fatal(err)
			}
			if g := len(hostGroups(hosts)); g != tc.groups {
				t.Fatalf("groups: %d, want %d", g, tc.groups)
			}
			f, done, c := newHostsFake()
			defer done()
			c.Hosts = hosts
			a := netip.MustParseAddr("203.0.113.7")
			if err := c.Ban(ctx, a, "block", "possessio-edge"); err != nil {
				t.Fatal(err)
			}
			if r := ours(f); len(r) != tc.groups || f.waf.creates != tc.groups {
				t.Fatalf("rules: %d (creates %d), want %d", len(r), f.waf.creates, tc.groups)
			}
			by := checkRules(t, f, hosts)
			for k, ps := range by {
				if !slices.Equal(ps, []netip.Prefix{netip.PrefixFrom(a, 32)}) {
					t.Fatalf("group %s holds %v", k[:40], ps)
				}
			}
			if len(f.rules) != 0 {
				t.Fatalf("no IP Access rule when the groups fit: %v", f.rules)
			}
			// a ban again writes nothing; a second address joins the rule of each group
			if err := c.Ban(ctx, a, "block", "possessio-edge"); err != nil || f.waf.creates != tc.groups {
				t.Fatalf("ban again: %v creates %d", err, f.waf.creates)
			}
			b := netip.MustParseAddr("198.51.100.20")
			if err := c.Ban(ctx, b, "block", "possessio-edge"); err != nil || len(ours(f)) != tc.groups {
				t.Fatalf("second address: %v %d rules", err, len(ours(f)))
			}
			for _, ps := range checkRules(t, f, hosts) {
				if len(ps) != 2 {
					t.Fatalf("each group holds both addresses: %v", ps)
				}
			}
			if n, err := c.Unban(ctx, a, "possessio-edge"); err != nil || n != 1 {
				t.Fatalf("unban counts the address once: %d %v", n, err)
			}
			if n, err := c.Unban(ctx, b, "possessio-edge"); err != nil || n != 1 || len(ours(f)) != 0 {
				t.Fatalf("second unban: %d %v %v", n, err, ours(f))
			}
		})
	}
}

// BK-BAN39: 32 long names did not fit one clause and were refused before; now they make two groups. A set that would
// need more rules per address than MaxScopedRules, or more than MaxCFHosts names, is refused with the reason.
func TestScopedHostGroupsLimits(t *testing.T) {
	if err := CheckHosts(longHostsN(32)); err != nil || len(hostGroups(longHostsN(32))) != 2 {
		t.Fatalf("32 long names: %v, %d groups", err, len(hostGroups(longHostsN(32))))
	}
	if err := CheckHosts(longHostsN(128)); err != nil || len(hostGroups(longHostsN(128))) != 5 {
		t.Fatalf("128 long names: %v, %d groups", err, len(hostGroups(longHostsN(128))))
	}
	if err := CheckHosts(hostsN(MaxCFHosts + 1)); err == nil || !strings.Contains(err.Error(), "1 to 128") {
		t.Fatalf("129 names: %v", err)
	}
	var huge []string // 128 names of 200 characters: 10 per clause, 13 groups
	for i := range 128 {
		huge = append(huge, fmt.Sprintf("h%03d.%s.%s.%s.com", i, strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63)))
	}
	for _, h := range huge {
		if !ValidHost(h) {
			t.Fatalf("test name not valid: %d %s", len(h), h)
		}
	}
	err := CheckHosts(huge)
	if err == nil || !strings.Contains(err.Error(), "rules per address") {
		t.Fatalf("names needing more than %d rules per address: %v", MaxScopedRules, err)
	}
	env := "POSSESSIO_BAN_EDGE=on\nPOSSESSIO_BAN_CF=on\nPOSSESSIO_BAN_CF_ZONE=" + testZone + "\nPOSSESSIO_BAN_CF_SCOPE=hosts\nPOSSESSIO_BAN_CF_HOSTS="
	if _, err := ParseEnv(env + strings.Join(hostsN(128), ",") + "\n"); err != nil {
		t.Fatalf("ban.env with 128 names: %v", err)
	}
	if _, err := ParseEnv(env + strings.Join(hostsN(129), ",") + "\n"); err == nil {
		t.Fatal("ban.env with 129 names accepted")
	}
}

// BK-BAN36, BK-BAN39: with two groups and room for only one more rule in the plan, the ban falls back to the zone
// (the address must be blocked on every name), says so, and reconciliation moves it to both groups once there is room.
func TestScopedHostGroupsFallBackOnlyWithoutRoom(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	c.Hosts = hostsN(128)
	f.waf.limit = 20
	for i := range 19 {
		f.addWAFRule("block", fmt.Sprintf(`(http.request.uri.path eq "/x%d")`, i), "admin", true, time.Now())
	}
	a := netip.MustParseAddr("203.0.113.7")
	err := c.Ban(ctx, a, "block", "possessio-edge")
	if !errors.Is(err, ErrZoneFallback) || len(f.rules) != 1 {
		t.Fatalf("one rule of room for two groups: %v %v", err, f.rules)
	}
	f.waf.rules = f.waf.rules[1:] // the admin frees one rule
	rep, err := c.Sync(ctx, "possessio-edge", "block", []netip.Addr{a}, time.Now())
	if err != nil || rep.Zone != 0 || len(f.rules) != 0 || len(ours(f)) != 2 {
		t.Fatalf("room again: %+v %v IP Access %v ours %d", rep, err, f.rules, len(ours(f)))
	}
	for _, ps := range checkRules(t, f, c.Hosts) {
		if !slices.Equal(ps, []netip.Prefix{netip.PrefixFrom(a, 32)}) {
			t.Fatalf("group holds %v", ps)
		}
	}
	// within the room, nothing goes to the zone
	b := netip.MustParseAddr("198.51.100.20")
	if err := c.Ban(ctx, b, "block", "possessio-edge"); err != nil || len(f.rules) != 0 {
		t.Fatalf("ban with room: %v %v", err, f.rules)
	}
}

// BK-BAN36, BK-BAN39: many addresses with two groups stay within MaxScopedRules; every address placed by name is in
// both groups, the rest is on the zone.
func TestScopedHostGroupsRuleCap(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	f.waf.limit = 1000
	c.Hosts = hostsN(128)
	var banned []netip.Addr
	for i := range 2000 {
		banned = append(banned, netip.AddrFrom4([4]byte{198, 18, byte(i / 250), byte(1 + i%250)}))
	}
	rep, err := c.Sync(ctx, "j1", "block", banned, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(ours(f)); n > MaxScopedRules || n < 2 {
		t.Fatalf("rules: %d", n)
	}
	by := checkRules(t, f, c.Hosts)
	if len(by) != 2 {
		t.Fatalf("groups with rules: %d", len(by))
	}
	var sets []map[netip.Prefix]bool
	for _, ps := range by {
		m := map[netip.Prefix]bool{}
		for _, p := range ps {
			m[p] = true
		}
		sets = append(sets, m)
	}
	both := 0
	for p := range sets[0] {
		if sets[1][p] {
			both++
		}
	}
	if both != rep.Added || rep.Added+rep.Zone != len(banned) || rep.Zone == 0 || len(f.rules) != rep.Zone {
		t.Fatalf("in both groups %d, report %+v, IP Access %d", both, rep, len(f.rules))
	}
	// again with the same list: what is in both groups stays, room left in a rule may take a few more, nothing
	// placed by name goes back to the zone
	rep2, err := c.Sync(ctx, "j1", "block", banned, time.Now())
	if err != nil || rep2.Kept != rep.Added || rep2.Zone > rep.Zone || rep2.Kept+rep2.Added+rep2.Zone != len(banned) {
		t.Fatalf("second sync: %+v %v", rep2, err)
	}
}

// BK-BAN37, BK-BAN39: the names grow from one group to two: reconciliation rewrites the old rule in place for one
// group and adds the address to the other; the old rule is never left with names that are not a group.
func TestScopedHostGroupsNamesChange(t *testing.T) {
	f, done, c := newHostsFake()
	defer done()
	a := netip.MustParseAddr("203.0.113.7")
	old := time.Now().Add(-time.Hour)
	id := f.addWAFRule("block", Expression([]netip.Prefix{netip.PrefixFrom(a, 32)}, ctfHosts), Note("j1"), true, old)
	c.Hosts = hostsN(128)
	rep, err := c.Sync(ctx, "j1", "block", []netip.Addr{a}, time.Now())
	if err != nil || rep.Zone != 0 {
		t.Fatalf("sync: %+v %v", rep, err)
	}
	if len(ours(f)) != 2 || f.wafRule(id) == nil {
		t.Fatalf("want the old rule rewritten plus one: %v", ours(f))
	}
	for _, ps := range checkRules(t, f, c.Hosts) {
		if !slices.Equal(ps, []netip.Prefix{netip.PrefixFrom(a, 32)}) {
			t.Fatalf("group holds %v", ps)
		}
	}
	// and back to one group: the second rule empties out once the address is in the only group
	c.Hosts = ctfHosts
	if _, err := c.Sync(ctx, "j1", "block", []netip.Addr{a}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	by := checkRules(t, f, c.Hosts)
	if len(by) != 1 {
		t.Fatalf("one group: %v", by)
	}
	for _, ps := range by {
		if !slices.Contains(ps, netip.PrefixFrom(a, 32)) {
			t.Fatalf("address lost: %v", ps)
		}
	}
}
