// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

// Decoy subdomain (S-0066, BK-TRAP01..TRAP12): one DNS name that no page links to, proxied by Cloudflare and pointing
// at the edge. Nobody legitimate has a reason to reach it, so whoever does is a scanner or an attacker: the edge
// sends the request straight to the deception zone (never to the protected application) and fail2ban puts the
// address under a short Cloudflare challenge, so the real names of the zone see it too.
//
// The record is the only DNS change this integration makes. It is created, changed and removed only when it carries
// TrapComment; a record somebody else wrote under that name stops the command instead of being replaced.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Files, commands and names of the decoy subdomain.
const (
	TrapEnv     = "/etc/possessio/cloudflare-trap.env"
	TrapAuth    = "/etc/possessio/secrets/cloudflare-trap.token"
	TrapCommand = "sudo /opt/possessio/current/deploy/container/cloudflare.sh trap apply cloudflare-trap.env"
	TrapAuthCmd = "sudo /opt/possessio/current/deploy/container/cloudflare.sh token trap"
	// TrapSuggestCmd reads the applications' pages on the server and drops names the zone has (BK-TRAP21).
	TrapSuggestCmd = "sudo /opt/possessio/current/deploy/container/cloudflare.sh trap suggest"
	// TrapComment marks the one record this integration owns (BK-TRAP03). No space, like NotePrefix.
	TrapComment = "possessio:trap"
	// TrapJail is the fail2ban jail fed by the edge's decoy lines.
	TrapJail = "possessio-trap"
	// TrapMode is what Cloudflare does to an address that touched the decoy: a challenge, never a block, because a
	// carrier, VPN or office address carries innocent people too (BK-TRAP07).
	TrapMode = "managed_challenge"
	// Ban length for a decoy hit: 15 minutes by default, at most one day (BK-TRAP07).
	TrapBanDefault = 900
	TrapBanMax     = 86400
	maxTrapRecords = 20
)

var trapKeyRe = regexp.MustCompile(`^POSSESSIO_TRAP_(ZONE|HOST|TARGET)$`)

// giveaway are words that tell a scanner the name is bait; a decoy must look like a forgotten real host (BK-TRAP02).
var giveaway = regexp.MustCompile(`(trap|honey|decoy|canary|isca|armadilha|possessio|deceive|engano|jail|jaula|tarpit|bait|fake)`)

// TrapSettings is cloudflare-trap.env: the zone, the decoy name and the IPv4 address of the edge it points at.
type TrapSettings struct {
	Zone   string
	Host   string
	Target netip.Addr
}

// ParseTrapEnv reads cloudflare-trap.env with the known keys only; nothing is executed.
func ParseTrapEnv(text string) (TrapSettings, error) {
	var s TrapSettings
	seen := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !trapKeyRe.MatchString(k) {
			return s, bad("key")
		}
		if !envValueRe.MatchString(v) {
			return s, bad("value " + k)
		}
		if seen[k] {
			return s, bad("repeated " + k)
		}
		seen[k] = true
		switch k {
		case "POSSESSIO_TRAP_ZONE":
			s.Zone = v
		case "POSSESSIO_TRAP_HOST":
			s.Host = v
		case "POSSESSIO_TRAP_TARGET":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return s, bad("POSSESSIO_TRAP_TARGET")
			}
			s.Target = a
		}
	}
	return s, s.Validate()
}

// ValidTrapHost checks a decoy name on its own: a lower-case DNS name with at least three labels (a subdomain), no
// wildcard, and no word that gives the bait away (BK-TRAP02).
func ValidTrapHost(h string) error {
	if len(h) > 253 || !hostnameRe.MatchString(h) || strings.Count(h, ".") < 2 {
		return bad("POSSESSIO_TRAP_HOST: a subdomain such as admin.example.com")
	}
	if giveaway.MatchString(strings.SplitN(h, ".", 2)[0]) {
		return bad("POSSESSIO_TRAP_HOST: the first label gives the bait away; use a name with the look of a real host (admin, staging, api-old)")
	}
	return nil
}

// Validate checks the zone id, the name and the target: a public IPv4 address, because the edge listens on IPv4
// only and a private address would never be reached through Cloudflare.
func (s TrapSettings) Validate() error {
	if !zoneRe.MatchString(s.Zone) {
		return bad("POSSESSIO_TRAP_ZONE")
	}
	if err := ValidTrapHost(s.Host); err != nil {
		return err
	}
	if !s.Target.IsValid() || !s.Target.Is4() || isSpared(s.Target) {
		return bad("POSSESSIO_TRAP_TARGET: the public IPv4 address of the edge")
	}
	return nil
}

func isSpared(a netip.Addr) bool {
	for _, p := range alwaysSpared {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// RenderTrapEnv writes cloudflare-trap.env back.
func (s TrapSettings) RenderTrapEnv() string {
	return "# Subdomínio isca (S-0066, spec/suite/edge-trap.md). Preparado pela console; aplique com\n" +
		"# " + TrapCommand + "\n" +
		"# O token (Zone · DNS · Edit, só esta zona) nunca fica aqui: grave com " + TrapAuthCmd + "\n" +
		"POSSESSIO_TRAP_ZONE=" + s.Zone + "\nPOSSESSIO_TRAP_HOST=" + s.Host + "\nPOSSESSIO_TRAP_TARGET=" + s.Target.String() + "\n"
}

// DNSRecord is one DNS record as the API returns it.
type DNSRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment"`
}

// Ours says whether the integration owns the record (BK-TRAP03).
func (r DNSRecord) Ours() bool { return r.Comment == TrapComment }

func (c *Client) dnsURL() string { return c.base() + "/zones/" + c.Zone + "/dns_records" }

// ZoneName asks Cloudflare the name of the zone, to check that the decoy is under it.
func (c *Client) ZoneName(ctx context.Context) (string, error) {
	env, _, err := c.do(ctx, http.MethodGet, c.base()+"/zones/"+c.Zone, nil)
	if err != nil {
		return "", err
	}
	var z struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(env.Result, &z); err != nil || !hostnameRe.MatchString(z.Name) {
		return "", errors.New("ban: zone answer without a valid name")
	}
	return z.Name, nil
}

// Records lists every record of one name, whatever its type or owner: the decision to create, change or stop is
// taken on all of them. The name filter of the API is only a hint; each record is checked again here.
func (c *Client) Records(ctx context.Context, name string) ([]DNSRecord, error) {
	q := url.Values{}
	q.Set("name", name)
	q.Set("per_page", strconv.Itoa(maxTrapRecords))
	env, _, err := c.do(ctx, http.MethodGet, c.dnsURL()+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	var all []DNSRecord
	if err := json.Unmarshal(env.Result, &all); err != nil {
		return nil, errors.New("ban: dns answer unreadable")
	}
	if len(all) > maxTrapRecords {
		return nil, errors.New("ban: too many records under the decoy name")
	}
	var out []DNSRecord
	for _, r := range all {
		if !strings.EqualFold(r.Name, name) {
			continue
		}
		if !idRe.MatchString(r.ID) {
			return nil, errors.New("ban: dns record with an invalid id")
		}
		out = append(out, r)
	}
	return out, nil
}

// TrapPlan is what Apply did or would do.
type TrapPlan struct {
	Action string // created | updated | unchanged
	ID     string
}

// ErrNotOurs stops the command when the name already has a record the integration did not create (BK-TRAP03).
var ErrNotOurs = errors.New("ban: the decoy name already has a DNS record that Possessio did not create; pick another name or remove it in the Cloudflare dashboard")

// ApplyTrap makes the zone hold exactly one record for the decoy: type A, proxied, pointing at the edge, with
// TrapComment (BK-TRAP03, BK-TRAP04). It refuses when the name is not under the zone or has a record of somebody
// else, and when the integration finds more than one record of its own (a state it did not create).
func (c *Client) ApplyTrap(ctx context.Context, s TrapSettings) (TrapPlan, error) {
	if err := s.Validate(); err != nil {
		return TrapPlan{}, err
	}
	if s.Zone != c.Zone {
		return TrapPlan{}, errors.New("ban: decoy zone differs from the token's zone")
	}
	zn, err := c.ZoneName(ctx)
	if err != nil {
		return TrapPlan{}, err
	}
	if !strings.HasSuffix(s.Host, "."+zn) {
		return TrapPlan{}, fmt.Errorf("ban: %s is not under the zone %s", s.Host, zn)
	}
	recs, err := c.Records(ctx, s.Host)
	if err != nil {
		return TrapPlan{}, err
	}
	var mine []DNSRecord
	for _, r := range recs {
		if !r.Ours() {
			return TrapPlan{}, ErrNotOurs
		}
		mine = append(mine, r)
	}
	body := map[string]any{"type": "A", "name": s.Host, "content": s.Target.String(), "proxied": true, "ttl": 1, "comment": TrapComment}
	switch len(mine) {
	case 0:
		env, _, err := c.do(ctx, http.MethodPost, c.dnsURL(), body)
		if err != nil {
			return TrapPlan{}, err
		}
		var r DNSRecord
		if err := json.Unmarshal(env.Result, &r); err != nil || !idRe.MatchString(r.ID) {
			return TrapPlan{}, errors.New("ban: created record without a valid id")
		}
		return TrapPlan{Action: "created", ID: r.ID}, nil
	case 1:
		r := mine[0]
		if r.Type == "A" && r.Content == s.Target.String() && r.Proxied {
			return TrapPlan{Action: "unchanged", ID: r.ID}, nil
		}
		// PUT replaces the whole record: type, content, proxy and comment together.
		if _, _, err := c.do(ctx, http.MethodPut, c.dnsURL()+"/"+r.ID, body); err != nil {
			return TrapPlan{}, err
		}
		return TrapPlan{Action: "updated", ID: r.ID}, nil
	default:
		return TrapPlan{}, errors.New("ban: more than one Possessio record under the decoy name; remove them with trap off and apply again")
	}
}

// TrapStatus describes the decoy in the zone: missing, ready, or wrong (with the reason).
func (c *Client) TrapStatus(ctx context.Context, s TrapSettings) (string, error) {
	recs, err := c.Records(ctx, s.Host)
	if err != nil {
		return "", err
	}
	if len(recs) == 0 {
		return "missing", nil
	}
	if len(recs) > 1 {
		return "wrong: more than one record", nil
	}
	r := recs[0]
	switch {
	case !r.Ours():
		return "wrong: record not created by Possessio", nil
	case !r.Proxied:
		return "wrong: proxy is off (the edge address would be public)", nil
	case r.Type != "A" || r.Content != s.Target.String():
		return "wrong: points elsewhere", nil
	}
	return "ready (record_id=" + r.ID + ")", nil
}

// RemoveTrap deletes the records of the decoy name that carry TrapComment and nothing else; 404 counts as removed.
func (c *Client) RemoveTrap(ctx context.Context, host string) (int, error) {
	if err := ValidTrapHost(host); err != nil {
		return 0, err
	}
	recs, err := c.Records(ctx, host)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range recs {
		if !r.Ours() {
			continue
		}
		_, status, err := c.do(ctx, http.MethodDelete, c.dnsURL()+"/"+r.ID, nil)
		if err != nil && status != http.StatusNotFound {
			return n, err
		}
		n++
	}
	return n, nil
}
