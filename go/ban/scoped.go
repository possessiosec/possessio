// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

// Ban limited to the host names of the protected applications (POSSESSIO_BAN_CF_SCOPE=hosts, BK-BAN33..BAN38). An IP
// Access rule covers every host name of the zone: a ban decided on the evidence of one application would also block
// the address on names Possessio does not protect (another scenario of the same zone, a site of another team). Here
// the ban is a custom rule of the zone's WAF (entrypoint of the http_request_firewall_custom phase) that matches the
// address only on the listed names:
//
//	(ip.src in {203.0.113.7 2001:db8:1:2::/64} and http.host in {"a.example.com" "b.example.com"})
//
// One rule per jail and mode holds many addresses, so the plan's rule limit (5 on Free, 20 on Pro) is not spent one
// address at a time. A rule that is full opens another, up to MaxScopedRules for the whole integration. When the
// names do not fit in one rule's host clause (maxHostsClause), they are split, sorted, into groups that each fit, and
// an address is banned by one rule per group (BK-BAN39): with two groups, each address sits in two rules. With no room
// (our cap, the plan's limit or any other refusal of the rule), the ban falls back to the IP Access rule of the zone
// and says so (ErrZoneFallback): the attacker stays blocked, more widely than asked, and reconciliation moves the
// address back to the custom rule once there is room.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"possessiosec.com/possessio/go/applimit"
)

// Scopes of a Cloudflare ban (POSSESSIO_BAN_CF_SCOPE).
const (
	ScopeZone  = "zone"  // IP Access rule: every host name of the zone (the behaviour before BK-BAN33)
	ScopeHosts = "hosts" // custom rule limited to POSSESSIO_BAN_CF_HOSTS
)

const (
	firewallPhase = "http_request_firewall_custom"
	// MaxExpression is Cloudflare's limit on the length of a rule expression (4096 characters below Enterprise).
	MaxExpression = 4096
	// maxHostsClause keeps at least half of an expression for addresses (about 120 IPv4 or 80 IPv6 /64 per rule).
	maxHostsClause = 2048
	// MaxScopedRules is how many custom rules the integration keeps in the zone, every jail together: half of the
	// Pro plan's 20, so the admin's own rules keep room. Past it a ban falls back to the zone (ErrZoneFallback).
	MaxScopedRules = 10
	// MaxCFHosts is the most names of POSSESSIO_BAN_CF_HOSTS: one per protected application (go/applimit, BK-CD92).
	MaxCFHosts = applimit.Max
)

// ErrZoneFallback says the address could not go into a custom rule limited to the host names and was banned on the
// whole zone instead (IP Access rule). The ban holds; callers report it and do not count it as a failure.
var ErrZoneFallback = errors.New("ban: no room for a custom rule limited to the host names; banned on the whole zone instead")

var (
	exprRe     = regexp.MustCompile(`^\(ip\.src in \{([0-9a-f.:/ ]+)\} and http\.host in \{([a-z0-9." -]+)\}\)$`)
	quotedHost = regexp.MustCompile(`^"([a-z0-9.-]{1,253})"$`)
)

// ValidHost reports whether h may go into a rule expression: a lower-case DNS name of LDH labels and dots, no
// wildcard, no port, at most 253 characters (the same form as cloudflare.env). Quotes, spaces, braces, backslashes
// and upper case never pass, so a name cannot close the string or the set it is written in (BK-BAN34).
func ValidHost(h string) bool {
	return len(h) <= 253 && hostnameRe.MatchString(h)
}

// CheckHosts validates the host names of the hosts scope: 1..MaxCFHosts names, valid, no repeats, split into host
// groups that each leave half of an expression for addresses (hostGroups), and no more groups than MaxScopedRules: a
// set that needs more rules per address than the integration may keep could never be banned by name.
func CheckHosts(hosts []string) error {
	if err := checkNames(hosts); err != nil {
		return err
	}
	if g := len(hostGroups(hosts)); g > MaxScopedRules {
		return fmt.Errorf("host names too long together: %d rules per address, the integration keeps at most %d", g, MaxScopedRules)
	}
	return nil
}

// checkNames: 1..MaxCFHosts lower-case DNS names, no repeats.
func checkNames(hosts []string) error {
	if len(hosts) == 0 || len(hosts) > MaxCFHosts {
		return fmt.Errorf("1 to %d host names", MaxCFHosts)
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if !ValidHost(h) {
			return fmt.Errorf("host name %q: lower-case DNS name only", safe(errors.New(h)))
		}
		if seen[h] {
			return fmt.Errorf("host name %s repeated", h)
		}
		seen[h] = true
	}
	return nil
}

// checkGroup validates the names of one rule: valid names (checkNames) whose clause fits maxHostsClause.
func checkGroup(hosts []string) error {
	if err := checkNames(hosts); err != nil {
		return err
	}
	if len(hostsClause(hosts)) > maxHostsClause {
		return errors.New("host names too long together for one rule")
	}
	return nil
}

// hostGroups splits the names, sorted, into consecutive groups whose host clause fits maxHostsClause (BK-BAN39). The
// same set always gives the same groups; about 95 names of 18 characters make one group, as before the split.
func hostGroups(hosts []string) [][]string {
	hs := slices.Clone(hosts)
	slices.Sort(hs)
	var out [][]string
	var cur []string
	for _, h := range hs {
		if len(cur) > 0 && len(hostsClause(append(slices.Clone(cur), h))) > maxHostsClause {
			out = append(out, cur)
			cur = nil
		}
		cur = append(cur, h)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// groupOf returns the index of the group with exactly these names, or -1 (a rule written for other names: stale).
func groupOf(groups [][]string, hosts []string) int {
	for i, g := range groups {
		if sameHosts(g, hosts) {
			return i
		}
	}
	return -1
}

// hostsClause writes the host part of the expression with the names sorted, so the same set always reads the same.
func hostsClause(hosts []string) string {
	hs := slices.Clone(hosts)
	slices.Sort(hs)
	q := make([]string, len(hs))
	for i, h := range hs {
		q[i] = `"` + h + `"`
	}
	return "http.host in {" + strings.Join(q, " ") + "}"
}

// prefixText writes one entry of the address set: a plain address for a single host, a CIDR for an IPv6 /64.
func prefixText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// Expression is the rule for these addresses on these host names. The caller has checked both (BanPrefix,
// CheckHosts); nothing else is ever written into it.
func Expression(ps []netip.Prefix, hosts []string) string {
	xs := make([]string, len(ps))
	for i, p := range ps {
		xs[i] = prefixText(p)
	}
	return "(ip.src in {" + strings.Join(xs, " ") + "} and " + hostsClause(hosts) + ")"
}

// parseExpression reads back an expression the integration wrote. Anything else (a rule edited by hand at
// Cloudflare) does not parse, and such a rule is never rewritten (BK-BAN36).
func parseExpression(expr string) ([]netip.Prefix, []string, bool) {
	if len(expr) > MaxExpression {
		return nil, nil, false
	}
	m := exprRe.FindStringSubmatch(expr)
	if m == nil {
		return nil, nil, false
	}
	var ps []netip.Prefix
	for _, x := range strings.Split(m[1], " ") {
		p, ok := parseEntry(x)
		if !ok || slices.Contains(ps, p) {
			return nil, nil, false
		}
		ps = append(ps, p)
	}
	var hs []string
	for _, x := range strings.Split(m[2], " ") {
		q := quotedHost.FindStringSubmatch(x)
		if q == nil || !ValidHost(q[1]) {
			return nil, nil, false
		}
		hs = append(hs, q[1])
	}
	if hostsClause(hs) != "http.host in {"+m[2]+"}" { // sorted, no repeats: exactly what Expression writes
		return nil, nil, false
	}
	return ps, hs, true
}

// parseEntry accepts what prefixText writes: an IPv4 or IPv6 address, or a canonical IPv6 /64.
func parseEntry(x string) (netip.Prefix, bool) {
	if strings.Contains(x, "/") {
		p, err := netip.ParsePrefix(x)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 64 || p.Masked() != p {
			return netip.Prefix{}, false
		}
		return p, true
	}
	a, err := netip.ParseAddr(x)
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// BanPrefix is what a custom rule blocks for an address (BK-BAN35): the address itself for IPv4; for IPv6 its /64,
// the block one subscriber line usually gets, so the attacker cannot step to the next address of the same line. When
// the /64 would cover a range that is never banned (the ignore list, trusted proxies, Cloudflare, private ranges),
// only the address is blocked.
func BanPrefix(a netip.Addr, spared []netip.Prefix) netip.Prefix {
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	p := netip.PrefixFrom(a, 64).Masked()
	for _, set := range [][]netip.Prefix{alwaysSpared, CloudflareRanges(), spared} {
		for _, q := range set {
			if q.Overlaps(p) {
				return netip.PrefixFrom(a, 128)
			}
		}
	}
	return p
}

// ScopedRule is one custom rule of the integration in the zone's entrypoint.
type ScopedRule struct {
	ID       string
	Jail     string
	Mode     string // block or managed_challenge (the rule's action)
	Prefixes []netip.Prefix
	Hosts    []string
	Enabled  bool
	Updated  time.Time
	Readable bool // the expression is in the integration's form; a rule that is not is never rewritten
}

type wireCustom struct {
	ID          string `json:"id"`
	Action      string `json:"action"`
	Expression  string `json:"expression"`
	Description string `json:"description"`
	Enabled     *bool  `json:"enabled"`
	LastUpdated string `json:"last_updated"`
}

type wireRuleset struct {
	ID    string       `json:"id"`
	Rules []wireCustom `json:"rules"`
}

func (c *Client) zoneURL() string { return c.base() + "/zones/" + c.Zone }

func (c *Client) entrypointURL() string {
	return c.zoneURL() + "/rulesets/phases/" + firewallPhase + "/entrypoint"
}

// entrypoint reads the zone's custom rules. A zone without the entrypoint answers 404: no rules, id "".
func (c *Client) entrypoint(ctx context.Context) (string, []ScopedRule, error) {
	env, status, err := c.do(ctx, http.MethodGet, c.entrypointURL(), nil)
	if status == http.StatusNotFound {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	return readRuleset(env)
}

func readRuleset(env *envelope) (string, []ScopedRule, error) {
	var rs wireRuleset
	if err := decodeAnswer(env.Result, &rs); err != nil || !idRe.MatchString(rs.ID) {
		return "", nil, errNotRuleset
	}
	var out []ScopedRule
	for _, w := range rs.Rules {
		if !idRe.MatchString(w.ID) || !strings.HasPrefix(w.Description, NotePrefix) {
			continue
		}
		jail := strings.TrimPrefix(w.Description, NotePrefix)
		if !jailRe.MatchString(jail) {
			continue
		}
		r := ScopedRule{ID: w.ID, Jail: jail, Mode: w.Action, Enabled: w.Enabled == nil || *w.Enabled}
		r.Updated, _ = time.Parse(time.RFC3339Nano, w.LastUpdated)
		if Modes[w.Action] {
			r.Prefixes, r.Hosts, r.Readable = parseExpression(w.Expression)
		}
		out = append(out, r)
	}
	return rs.ID, out, nil
}

// ScopedRules lists the custom rules of the integration, for one jail ("" = every jail).
func (c *Client) ScopedRules(ctx context.Context, jail string) ([]ScopedRule, error) {
	if jail != "" && !jailRe.MatchString(jail) {
		return nil, errors.New("ban: invalid jail name")
	}
	_, rules, err := c.entrypoint(ctx)
	if err != nil {
		return nil, err
	}
	var out []ScopedRule
	for _, r := range rules {
		if jail == "" || r.Jail == jail {
			out = append(out, r)
		}
	}
	return out, nil
}

// ruleBody is the only place an expression is written for Cloudflare. It checks again what goes into it, whatever
// path called it (ban, unban, sync): the host names (CheckHosts: DNS names only, so no quote, backslash, brace,
// parenthesis, space or non-ASCII letter can reach the expression), every address in the canonical form parseEntry
// reads back, the action and the jail (BK-BAN34). A Client built without ParseEnv cannot write a rule with a name
// that would change the meaning of the expression.
func (c *Client) ruleBody(ps []netip.Prefix, hosts []string, mode, jail string, enabled bool) (map[string]any, error) {
	if err := CheckHosts(c.Hosts); err != nil {
		return nil, errors.New("ban: " + err.Error())
	}
	if err := checkGroup(hosts); err != nil {
		return nil, errors.New("ban: " + err.Error())
	}
	if !Modes[mode] || !jailRe.MatchString(jail) {
		return nil, errors.New("ban: invalid mode or jail for a custom rule")
	}
	for _, p := range ps {
		if q, ok := parseEntry(prefixText(p)); !ok || q != p {
			return nil, errors.New("ban: address not in the form of a custom rule")
		}
	}
	return map[string]any{"action": mode, "expression": Expression(ps, hosts), "description": Note(jail), "enabled": enabled}, nil
}

// putRule writes the addresses of one rule with these host names (a group of the current ones, or the rule's own on an
// unban); an empty set deletes the rule. The rule
// stays enabled or disabled as it was: disabling a rule of the integration at Cloudflare is the switch that stops
// its blocking without a deploy, and the integration never turns it back on (BK-BAN37).
func (c *Client) putRule(ctx context.Context, rsID, id string, ps []netip.Prefix, hosts []string, mode, jail string, enabled bool) error {
	if !idRe.MatchString(rsID) || !idRe.MatchString(id) {
		return errors.New("ban: invalid rule id")
	}
	u := c.zoneURL() + "/rulesets/" + rsID + "/rules/" + id
	if len(ps) == 0 {
		_, status, err := c.do(ctx, http.MethodDelete, u, nil)
		if status == http.StatusNotFound {
			return nil
		}
		return err
	}
	body, err := c.ruleBody(ps, hosts, mode, jail, enabled)
	if err != nil {
		return err
	}
	_, _, err = c.do(ctx, http.MethodPatch, u, body)
	return err
}

// createRule adds a rule at the end of the entrypoint, creating the entrypoint when the zone has none. The
// entrypoint is created with POST, which fails when one exists, never with PUT, which would replace the admin's rules.
func (c *Client) createRule(ctx context.Context, rsID string, ps []netip.Prefix, hosts []string, mode, jail string) error {
	body, err := c.ruleBody(ps, hosts, mode, jail, true)
	if err != nil {
		return err
	}
	if rsID != "" {
		_, _, err := c.do(ctx, http.MethodPost, c.zoneURL()+"/rulesets/"+rsID+"/rules", body)
		return err
	}
	_, _, err = c.do(ctx, http.MethodPost, c.zoneURL()+"/rulesets", map[string]any{"name": "default", "kind": "zone",
		"phase": firewallPhase, "rules": []any{body}})
	if err == nil {
		return nil
	}
	// Someone created the entrypoint meanwhile: add the rule to it.
	id, _, lerr := c.entrypoint(ctx)
	if lerr != nil || id == "" {
		return err
	}
	_, _, err = c.do(ctx, http.MethodPost, c.zoneURL()+"/rulesets/"+id+"/rules", body)
	return err
}

// errNotRuleset is an answer of the rulesets API that is not a ruleset (an API change, a proxy in the way).
var errNotRuleset = errors.New("ban: cloudflare ruleset is not a ruleset")

// errRuleCap is the integration's own cap (MaxScopedRules) as the reason of a fallback.
var errRuleCap = fmt.Errorf("ban: the integration already keeps %d custom rules in the zone", MaxScopedRules)

// noRoom says the custom rule path failed for a reason the IP Access rule of the zone may not share: the plan's
// limit, the expression, the rule gone meanwhile, 403 (a token without Zone WAF), 429 or 5xx after the retries, or an
// answer that is not strict JSON or not a ruleset. Then the ban falls back to the zone instead of failing open, and
// says why. 401 (token invalid for every API) and network failures are errors.
func noRoom(err error) bool {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status != http.StatusUnauthorized
	}
	return errors.Is(err, errNotRuleset)
}

// fallback is the error of a ban that went to the whole zone, with the reason; errors.Is(err, ErrZoneFallback) holds.
func fallback(why error) error {
	if why == nil {
		why = errRuleCap
	}
	return fmt.Errorf("%w (%s)", ErrZoneFallback, safe(why))
}

func sameHosts(a, b []string) bool { return hostsClause(a) == hostsClause(b) }

func containsPrefix(ps []netip.Prefix, p netip.Prefix) bool { return slices.Contains(ps, p) }

// place puts prefixes into the rules of the jail and mode, once per host group (BK-BAN39): an address is banned by
// name only when every group has it. It returns the prefixes some group could not take because Cloudflare refused
// (noRoom) or there was no room, with the last reason (nil: the integration's cap); any other failure (401, network)
// is returned as an error. A prefix that some groups took and another did not still goes back as left: the caller
// bans it on the zone, and the rules that hold it stay until reconciliation finds room for the missing group.
func (c *Client) place(ctx context.Context, rsID string, rules []ScopedRule, ps []netip.Prefix, mode, jail string) ([]netip.Prefix, error, error) {
	groups := hostGroups(c.Hosts)
	rules = slices.Clone(rules) // updated as rules are written, so the next group sees them
	n := len(rules)
	failed := map[netip.Prefix]bool{}
	var why error
	todo := ps
	for gi, g := range groups {
		// Each group may open its share of the rules still free, so the first group cannot take every rule and leave
		// the others none (an address in some groups only is banned on the zone anyway). The next group only gets the
		// prefixes every group before it holds.
		room := max(MaxScopedRules-n, 0) / (len(groups) - gi)
		left, w, err := c.placeGroup(ctx, &rsID, &rules, &n, n+room, groups, g, todo, mode, jail)
		if err != nil {
			return nil, nil, err
		}
		if w != nil {
			why = w
		}
		var next []netip.Prefix
		for _, p := range left {
			failed[p] = true
		}
		for _, p := range todo {
			if !failed[p] {
				next = append(next, p)
			}
		}
		todo = next
	}
	var left []netip.Prefix
	for _, p := range ps {
		if failed[p] {
			left = append(left, p)
		}
	}
	return left, why, nil
}

// placeGroup puts prefixes into the rules of one host group: first into readable rules of the group with room (a rule
// written for names that are no longer a group is rewritten for this one; a disabled rule is filled and stays
// disabled), then into new rules while the integration is under limit (its share of MaxScopedRules). A prefix the
// group already holds is not written again.
func (c *Client) placeGroup(ctx context.Context, rsID *string, rules *[]ScopedRule, n *int, limit int, groups [][]string, g []string, ps []netip.Prefix, mode, jail string) ([]netip.Prefix, error, error) {
	rs := *rules
	if *rsID == "" && len(rs) > 0 { // an earlier group created the entrypoint: its id for this group's rules
		id, _, err := c.entrypoint(ctx)
		if err != nil {
			if noRoom(err) {
				return ps, err, nil
			}
			return nil, nil, err
		}
		*rsID = id
	}
	held := map[netip.Prefix]bool{}
	for _, r := range rs {
		if r.Jail == jail && r.Mode == mode && r.Readable && sameHosts(r.Hosts, g) {
			for _, p := range r.Prefixes {
				held[p] = true
			}
		}
	}
	var left []netip.Prefix
	for _, p := range ps {
		if !held[p] {
			left = append(left, p)
		}
	}
	var why error
	for i, r := range rs {
		if len(left) == 0 {
			break
		}
		if r.Jail != jail || r.Mode != mode || !r.Readable {
			continue
		}
		same := sameHosts(r.Hosts, g)
		if !same && groupOf(groups, r.Hosts) >= 0 {
			continue // a rule of another group
		}
		cur := slices.Clone(r.Prefixes)
		var rest []netip.Prefix
		for _, p := range left {
			if containsPrefix(cur, p) {
				continue // already in this rule (one written for older names)
			}
			if len(Expression(append(slices.Clone(cur), p), g)) <= MaxExpression {
				cur = append(cur, p)
			} else {
				rest = append(rest, p)
			}
		}
		if len(cur) == len(r.Prefixes) && same {
			left = rest
			continue
		}
		if err := c.putRule(ctx, *rsID, r.ID, cur, g, mode, jail, r.Enabled); err != nil {
			if !noRoom(err) {
				return nil, nil, err
			}
			why = err
			continue // this rule cannot be rewritten; try the next one or a new one
		}
		rs[i].Prefixes, rs[i].Hosts = cur, slices.Clone(g)
		left = rest
	}
	for len(left) > 0 {
		if *n >= limit || *n >= MaxScopedRules {
			*rules = rs
			return left, why, nil
		}
		var chunk []netip.Prefix
		for len(left) > 0 && len(Expression(append(slices.Clone(chunk), left[0]), g)) <= MaxExpression {
			chunk, left = append(chunk, left[0]), left[1:]
		}
		if err := c.createRule(ctx, *rsID, chunk, g, mode, jail); err != nil {
			if !noRoom(err) {
				return nil, nil, err
			}
			*rules = rs
			return append(chunk, left...), err, nil // the plan's limit or another refusal: no room
		}
		*n++
		rs = append(rs, ScopedRule{Jail: jail, Mode: mode, Prefixes: chunk, Hosts: slices.Clone(g), Enabled: true, Readable: true, Updated: time.Now()})
		if *rsID == "" && len(left) > 0 { // the entrypoint now exists: its id for the next rule
			id, _, err := c.entrypoint(ctx)
			if err != nil {
				*rules = rs
				if noRoom(err) {
					return left, err, nil
				}
				return nil, nil, err
			}
			*rsID = id
		}
	}
	*rules = rs
	return nil, why, nil
}

// banHosts is Ban in the hosts scope. Any failure of the custom rule path that the IP Access rule may not share
// (noRoom), reading the entrypoint included, bans on the whole zone and returns the reason with ErrZoneFallback:
// never a ban that silently reaches neither rule.
func (c *Client) banHosts(ctx context.Context, a netip.Addr, mode, jail string) error {
	if err := CheckHosts(c.Hosts); err != nil {
		return errors.New("ban: " + err.Error())
	}
	var left []netip.Prefix
	var why error
	rsID, rules, err := c.entrypoint(ctx)
	switch {
	case err == nil:
		if left, why, err = c.place(ctx, rsID, rules, []netip.Prefix{BanPrefix(a, c.Spared)}, mode, jail); err != nil {
			return err
		}
	case noRoom(err):
		left, why = []netip.Prefix{BanPrefix(a, c.Spared)}, err
	default:
		return err
	}
	if len(left) == 0 {
		return nil
	}
	if err := c.banZone(ctx, a, mode, jail); err != nil {
		return fmt.Errorf("%w; custom rule: %s", err, safe(why))
	}
	return fallback(why)
}

// unbanHosts removes the address from the custom rules of the jail (every mode) and any IP Access rule of the jail
// for it (a fallback, or a ban from before the scope changed). An IPv6 address takes its /64 out. Both forms are
// always tried: a custom rule that cannot be read or rewritten does not keep the IP Access rule in place, and the
// error says what is left (fail2ban logs it; the next reconciliation removes it).
func (c *Client) unbanHosts(ctx context.Context, a netip.Addr, jail string) (int, error) {
	n, cerr := c.unbanCustom(ctx, a, jail)
	m, zerr := c.unbanZone(ctx, a, jail)
	return n + m, errors.Join(cerr, zerr)
}

func (c *Client) unbanCustom(ctx context.Context, a netip.Addr, jail string) (int, error) {
	rsID, rules, err := c.entrypoint(ctx)
	if err != nil {
		return 0, err
	}
	// With several host groups (BK-BAN39) one address sits in one rule per group: it counts once per mode.
	type entry struct {
		mode string
		p    netip.Prefix
	}
	gone := map[entry]bool{}
	var errs []error
	for _, r := range rules {
		if r.Jail != jail || !r.Readable {
			continue
		}
		var keep, out []netip.Prefix
		for _, p := range r.Prefixes {
			if !p.Contains(a) {
				keep = append(keep, p)
			} else {
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			continue
		}
		// The rule keeps its own names: an unban only takes the address out, it never widens or moves a rule.
		if err := c.putRule(ctx, rsID, r.ID, keep, r.Hosts, r.Mode, jail, r.Enabled); err != nil {
			errs = append(errs, err) // the other rules of the jail still lose the address
			continue
		}
		for _, p := range out {
			gone[entry{r.Mode, p}] = true
		}
	}
	return len(gone), errors.Join(errs...)
}

// syncHosts is Sync in the hosts scope: addresses that are no longer banned go (unless their rule changed within
// MinAge), rules with stale host names are rewritten, banned addresses missing from the custom rules are added
// (falling back to the zone when there is no room), and IP Access rules of the jail go once the address is in a
// custom rule.
func (c *Client) syncHosts(ctx context.Context, jail, mode string, banned []netip.Addr, now time.Time) (SyncReport, error) {
	var rep SyncReport
	if err := CheckHosts(c.Hosts); err != nil {
		return rep, errors.New("ban: " + err.Error())
	}
	want := map[netip.Prefix]netip.Addr{}
	var order []netip.Prefix
	for _, a := range banned {
		p := BanPrefix(a, c.Spared)
		if _, ok := want[p]; !ok {
			want[p] = a
			order = append(order, p)
		}
	}
	// Remove what is no longer wanted first, with the rules as they were before this run touched them: a rule changed
	// within MinAge keeps every address (one may be a ban fail2ban is still writing to its list).
	rsID, rules, err := c.entrypoint(ctx)
	if err != nil {
		if !noRoom(err) {
			return rep, err
		}
		// The custom rules cannot be read (a token without Zone WAF, the rulesets API failing): every banned address
		// goes on the whole zone, as a ban would, and the report says how many and why. Nothing is removed from
		// custom rules this run cannot see; the next run with them readable moves the addresses back.
		zr, zerr := c.syncZone(ctx, jail, mode, banned, now)
		zr.Zone, zr.Why = len(banned), safe(fallback(err))
		return zr, zerr
	}
	// A rule written for names that are no longer a group (the names changed) is rewritten in place for a group: the
	// one with the fewest rules of its jail and mode, so one group of names reads exactly as before the split.
	groups := hostGroups(c.Hosts)
	per := map[string][]int{} // mode -> rules per group, of this jail
	for _, r := range rules {
		if r.Jail == jail && r.Readable {
			if per[r.Mode] == nil {
				per[r.Mode] = make([]int, len(groups))
			}
			if gi := groupOf(groups, r.Hosts); gi >= 0 {
				per[r.Mode][gi]++
			}
		}
	}
	for _, r := range rules {
		if r.Jail != jail || !r.Readable {
			continue
		}
		target := r.Hosts
		if groupOf(groups, r.Hosts) < 0 {
			cnt, best := per[r.Mode], 0
			for gi := range cnt {
				if cnt[gi] < cnt[best] {
					best = gi
				}
			}
			cnt[best]++
			target = groups[best]
		}
		young := r.Updated.IsZero() || now.Sub(r.Updated) < MinAge
		var keep []netip.Prefix
		for _, p := range r.Prefixes {
			_, wanted := want[p]
			switch {
			case wanted && r.Mode == mode:
				keep = append(keep, p)
			case young:
				keep = append(keep, p)
				rep.Young++
			default:
				rep.Removed++
			}
		}
		if len(keep) == len(r.Prefixes) && sameHosts(r.Hosts, target) {
			continue
		}
		// With longer names than before, what no longer fits leaves this rule; the wanted ones go back below.
		for len(keep) > 0 && len(Expression(keep, target)) > MaxExpression {
			keep = keep[:len(keep)-1]
		}
		if err := c.putRule(ctx, rsID, r.ID, keep, target, r.Mode, jail, r.Enabled); err != nil {
			return rep, err
		}
	}
	// Then add what is missing, with the rules as they are now.
	if rsID, rules, err = c.entrypoint(ctx); err != nil {
		return rep, err
	}
	// Kept: every host group already holds the address (BK-BAN39).
	have := map[netip.Prefix]int{}
	for gi, g := range groups {
		in := map[netip.Prefix]bool{}
		for _, r := range rules {
			if r.Jail == jail && r.Mode == mode && r.Readable && sameHosts(r.Hosts, g) {
				for _, p := range r.Prefixes {
					in[p] = true
				}
			}
		}
		for p := range in {
			if have[p] == gi {
				have[p] = gi + 1
			}
		}
	}
	var missing []netip.Prefix
	for _, p := range order {
		if have[p] == len(groups) {
			rep.Kept++
		} else {
			missing = append(missing, p)
		}
	}
	left, why, err := c.place(ctx, rsID, rules, missing, mode, jail)
	if err != nil {
		return rep, err
	}
	if len(left) > 0 {
		rep.Why = safe(fallback(why))
	}
	rep.Added = len(missing) - len(left)
	zone := map[netip.Addr]bool{}
	for _, p := range left {
		a := want[p]
		if err := c.banZone(ctx, a, mode, jail); err != nil {
			return rep, err
		}
		zone[a] = true
		rep.Zone++
	}
	// IP Access rules of the jail: a fallback that is still needed stays; one whose address is now in a custom rule
	// goes; one whose address is no longer banned goes once it is older than MinAge.
	access, err := c.Rules(ctx, nil, jail)
	if err != nil {
		return rep, err
	}
	for _, r := range access {
		v, perr := netip.ParseAddr(r.Value)
		if perr == nil {
			v = v.Unmap()
			if zone[v] {
				continue
			}
			if _, wanted := want[BanPrefix(v, c.Spared)]; wanted {
				if err := c.Delete(ctx, r.ID); err != nil {
					return rep, err
				}
				continue
			}
		}
		if r.Created.IsZero() || now.Sub(r.Created) < MinAge {
			rep.Young++
			continue
		}
		if err := c.Delete(ctx, r.ID); err != nil {
			return rep, err
		}
		rep.Removed++
	}
	return rep, nil
}

// PurgeScoped removes every custom rule of the integration, or of one jail. Rules whose description is not exactly
// the integration's are never touched; a rule of ours edited by hand goes too, since its note says it is ours.
func (c *Client) PurgeScoped(ctx context.Context, jail string) (int, error) {
	if jail != "" && !jailRe.MatchString(jail) {
		return 0, errors.New("ban: invalid jail name")
	}
	rsID, rules, err := c.entrypoint(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rules {
		if jail != "" && r.Jail != jail {
			continue
		}
		if err := c.putRule(ctx, rsID, r.ID, nil, nil, r.Mode, r.Jail, r.Enabled); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
