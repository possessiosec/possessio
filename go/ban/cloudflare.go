// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// DefaultAPI is Cloudflare's API v4.
const DefaultAPI = "https://api.cloudflare.com/client/v4"

// NotePrefix marks the IP Access rules this integration creates. Only rules whose note is exactly NotePrefix+jail
// are listed, removed or reconciled; a rule someone wrote by hand is never touched (BK-BAN11). No space in the note:
// the unban of the stock fail2ban action lost rules because a note with a space went into the query unencoded.
const NotePrefix = "possessio-ban:"

var (
	zoneRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	jailRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`)
	idRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	safeRe  = regexp.MustCompile(`[^A-Za-z0-9 .,:_()-]`)
)

// Modes Cloudflare applies to a banned address. managed_challenge lets a person through after a check.
var Modes = map[string]bool{"block": true, "managed_challenge": true}

// Note is the note of the rules of one jail.
func Note(jail string) string { return NotePrefix + jail }

// Client talks to the IP Access rules of one zone and, in the hosts scope, to its custom rules. The token is only
// ever sent in the Authorization header: it is never in a URL, an argument, an error or a log line (BK-BAN02).
type Client struct {
	API   string // DefaultAPI when empty
	Zone  string
	token string
	HTTP  *http.Client
	Sleep func(time.Duration) // retry pause; time.Sleep when nil
	// Hosts, when not empty, limits a ban to these host names with a custom rule of the zone's WAF instead of an IP
	// Access rule of the whole zone (POSSESSIO_BAN_CF_SCOPE=hosts, BK-BAN33; see scoped.go).
	Hosts []string
	// Spared are the ranges that are never banned besides the built-in ones; in the hosts scope an IPv6 /64 that
	// would cover one of them shrinks to the address (BK-BAN35).
	Spared []netip.Prefix
}

// NewClient checks the zone and the token format.
func NewClient(zone, token string) (*Client, error) {
	if !zoneRe.MatchString(zone) {
		return nil, errors.New("ban: zone id must be 32 lowercase hex characters")
	}
	if !tokenRe.MatchString(token) {
		return nil, errors.New("ban: token has an unexpected format")
	}
	return &Client{Zone: zone, token: token, HTTP: &http.Client{Timeout: 15 * time.Second}}, nil
}

// LoadToken reads the token file the admin wrote on the server (BK-BAN02): a regular file, not a link, readable only
// by its owner, owned by the user running this process (root for fail2ban), at most 512 bytes, one token.
func LoadToken(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("ban: token file %s: missing", path)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("ban: token file %s: not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("ban: token file %s: must be 0600 (now %o)", path, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return "", fmt.Errorf("ban: token file %s: owned by another user", path)
	}
	if fi.Size() > 512 {
		return "", fmt.Errorf("ban: token file %s: too large", path)
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // the admin's file on the server
	if err != nil {
		return "", fmt.Errorf("ban: token file %s: unreadable", path)
	}
	t := strings.TrimSpace(string(raw))
	if !tokenRe.MatchString(t) {
		return "", fmt.Errorf("ban: token file %s: unexpected format", path)
	}
	return t, nil
}

// Rule is one IP Access rule as the API returns it.
type Rule struct {
	ID      string
	Mode    string
	Target  string
	Value   string
	Notes   string
	Created time.Time
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type envelope struct {
	Success    bool            `json:"success"`
	Errors     []apiError      `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

type wireRule struct {
	ID            string `json:"id"`
	Mode          string `json:"mode"`
	Notes         string `json:"notes"`
	CreatedOn     string `json:"created_on"`
	Configuration struct {
		Target string `json:"target"`
		Value  string `json:"value"`
	} `json:"configuration"`
}

// StatusError is a refusal from the API: the HTTP status and Cloudflare's codes, never the request.
type StatusError struct {
	Status int
	Codes  []int
	Msg    string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("ban: cloudflare answered %d %v %s", e.Status, e.Codes, e.Msg)
}

func (c *Client) base() string {
	if c.API != "" {
		return strings.TrimRight(c.API, "/")
	}
	return DefaultAPI
}

func (c *Client) rulesURL() string {
	return c.base() + "/zones/" + c.Zone + "/firewall/access_rules/rules"
}

// MaxAnswer caps a Cloudflare answer; a larger one is refused, never cut (BK-BAN08).
const MaxAnswer = 1 << 20

// decodeAnswer reads a Cloudflare answer strictly before mapping it (BK-BAN08): go/jsonstrict refuses duplicate
// members, data after the value, invalid UTF-8 and nesting past 16 levels, and keys that differ only in case are
// refused too (encoding/json matches them case-insensitively, so "Success" could shadow "success"). Members the
// structs do not name are ignored on purpose: Cloudflare adds fields to its answers, and refusing them would stop
// bans and unbans on an API change that changes nothing for us.
func decodeAnswer(raw []byte, v any) error {
	root, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return err
	}
	if !distinctFold(root) {
		return jsonstrict.ErrInvalid
	}
	return json.Unmarshal(raw, v)
}

// distinctFold reports whether no object in v has two keys that are equal ignoring case.
func distinctFold(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		seen := make(map[string]bool, len(x))
		for k, e := range x {
			f := strings.ToLower(k)
			if seen[f] || !distinctFold(e) {
				return false
			}
			seen[f] = true
		}
	case []any:
		for _, e := range x {
			if !distinctFold(e) {
				return false
			}
		}
	}
	return true
}

// do sends one request with up to three tries on 429 and 5xx (BK-BAN08) and decodes the envelope strictly
// (decodeAnswer, at most MaxAnswer bytes).
func (c *Client) do(ctx context.Context, method, u string, body any) (*envelope, int, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, 0, err
		}
	}
	sleep := c.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	var lastErr error
	for try := 0; try < 3; try++ {
		if try > 0 {
			sleep(time.Duration(try) * time.Second)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			// The url.Error carries the URL, never the header; strip it anyway to keep the message short.
			lastErr = fmt.Errorf("ban: cloudflare unreachable (%s)", safe(errors.Unwrap(err)))
			if ctx.Err() != nil {
				return nil, 0, lastErr
			}
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer+1))
		_ = resp.Body.Close()
		if err != nil {
			lastErr = errors.New("ban: cloudflare answer unreadable")
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = &StatusError{Status: resp.StatusCode}
			continue
		}
		if len(raw) > MaxAnswer {
			return nil, resp.StatusCode, &StatusError{Status: resp.StatusCode, Msg: "answer too large"}
		}
		var env envelope
		if err := decodeAnswer(raw, &env); err != nil {
			return nil, resp.StatusCode, &StatusError{Status: resp.StatusCode, Msg: "answer is not strict JSON"}
		}
		if resp.StatusCode/100 != 2 || !env.Success {
			se := &StatusError{Status: resp.StatusCode}
			for i, e := range env.Errors {
				if i == 4 {
					break
				}
				se.Codes = append(se.Codes, e.Code)
				if i == 0 {
					se.Msg = safe(errors.New(e.Message))
				}
			}
			return &env, resp.StatusCode, se
		}
		return &env, resp.StatusCode, nil
	}
	return nil, 0, lastErr
}

func safe(err error) string {
	if err == nil {
		return ""
	}
	s := safeRe.ReplaceAllString(err.Error(), "_")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func target(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}

// Ban creates the block for one address (BK-BAN07): an IP Access rule of the zone or, with Hosts, the address in the
// custom rule of the jail limited to those names (BK-BAN33). An address that already has the rule of this jail
// counts as banned: fail2ban bans again what it restores from its database when it starts. In the hosts scope,
// ErrZoneFallback means the address was banned on the whole zone because no custom rule had room.
func (c *Client) Ban(ctx context.Context, a netip.Addr, mode, jail string) error {
	if !Modes[mode] {
		return errors.New("ban: mode must be block or managed_challenge")
	}
	if !jailRe.MatchString(jail) {
		return errors.New("ban: invalid jail name")
	}
	if len(c.Hosts) > 0 {
		return c.banHosts(ctx, a, mode, jail)
	}
	return c.banZone(ctx, a, mode, jail)
}

// banZone is the IP Access rule of the zone for one address.
func (c *Client) banZone(ctx context.Context, a netip.Addr, mode, jail string) error {
	body := map[string]any{"mode": mode, "configuration": map[string]string{"target": target(a), "value": a.String()}, "notes": Note(jail)}
	_, _, err := c.do(ctx, http.MethodPost, c.rulesURL(), body)
	if err == nil {
		return nil
	}
	var se *StatusError
	if errors.As(err, &se) && se.Status >= 400 && se.Status < 500 && se.Status != 401 && se.Status != 403 {
		rules, lerr := c.Rules(ctx, &a, jail)
		if lerr == nil {
			for _, r := range rules {
				if r.Mode == mode {
					return nil
				}
			}
		}
	}
	return err
}

// Unban removes every rule of this jail for the address (BK-BAN09) and says how many it removed. A rule that is
// already gone counts as removed. Rules of other jails and rules written by hand stay. In the hosts scope the address
// leaves the custom rules of the jail, and any IP Access rule of the jail for it goes too.
func (c *Client) Unban(ctx context.Context, a netip.Addr, jail string) (int, error) {
	if !jailRe.MatchString(jail) {
		return 0, errors.New("ban: invalid jail name")
	}
	if len(c.Hosts) > 0 {
		return c.unbanHosts(ctx, a, jail)
	}
	return c.unbanZone(ctx, a, jail)
}

func (c *Client) unbanZone(ctx context.Context, a netip.Addr, jail string) (int, error) {
	rules, err := c.Rules(ctx, &a, jail)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rules {
		if err := c.Delete(ctx, r.ID); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Delete removes one rule by id; 404 counts as removed.
func (c *Client) Delete(ctx context.Context, id string) error {
	if !idRe.MatchString(id) {
		return errors.New("ban: invalid rule id")
	}
	_, status, err := c.do(ctx, http.MethodDelete, c.rulesURL()+"/"+id, map[string]string{"cascade": "none"})
	if status == http.StatusNotFound {
		return nil
	}
	return err
}

// maxPages bounds a listing: 100 pages of 100 rules.
const maxPages = 100

// Rules lists the rules of this integration, for one jail ("" = every jail of the integration) and, when a is not
// nil, for one address. The API filters are only a hint: every rule is checked again here, so a rule that does not
// carry the exact note is never returned.
func (c *Client) Rules(ctx context.Context, a *netip.Addr, jail string) ([]Rule, error) {
	if jail != "" && !jailRe.MatchString(jail) {
		return nil, errors.New("ban: invalid jail name")
	}
	q := url.Values{}
	q.Set("per_page", "100")
	if jail != "" {
		q.Set("notes", Note(jail))
	} else {
		q.Set("notes", NotePrefix)
	}
	if a != nil {
		q.Set("configuration.target", target(*a))
		q.Set("configuration.value", a.String())
	}
	var out []Rule
	for page := 1; page <= maxPages; page++ {
		q.Set("page", strconv.Itoa(page))
		env, _, err := c.do(ctx, http.MethodGet, c.rulesURL()+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var list []wireRule
		if err := json.Unmarshal(env.Result, &list); err != nil {
			return nil, errors.New("ban: cloudflare list is not a list")
		}
		for _, w := range list {
			if !idRe.MatchString(w.ID) {
				continue
			}
			if jail != "" && w.Notes != Note(jail) {
				continue
			}
			if jail == "" && (!strings.HasPrefix(w.Notes, NotePrefix) || !jailRe.MatchString(strings.TrimPrefix(w.Notes, NotePrefix))) {
				continue
			}
			if a != nil {
				v, err := netip.ParseAddr(w.Configuration.Value)
				if err != nil || v.Unmap() != *a {
					continue
				}
			}
			r := Rule{ID: w.ID, Mode: w.Mode, Target: w.Configuration.Target, Value: w.Configuration.Value, Notes: w.Notes}
			r.Created, _ = time.Parse(time.RFC3339Nano, w.CreatedOn)
			out = append(out, r)
		}
		if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages || len(list) == 0 {
			return out, nil
		}
	}
	return nil, errors.New("ban: more rules than one listing reads; clean the zone by hand")
}

// Verify checks that the token is active and can read the rules of the zone (BK-BAN03). It does not create a rule.
func (c *Client) Verify(ctx context.Context) error {
	env, _, err := c.do(ctx, http.MethodGet, c.base()+"/user/tokens/verify", nil)
	if err != nil {
		return err
	}
	var st struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(env.Result, &st) != nil || st.Status != "active" {
		return errors.New("ban: token is not active")
	}
	if _, _, err = c.do(ctx, http.MethodGet, c.rulesURL()+"?per_page=1", nil); err != nil || len(c.Hosts) == 0 {
		return err
	}
	// Hosts scope: the custom rules must be readable too (Zone · WAF); a zone without them answers 404.
	_, _, err = c.entrypoint(ctx)
	return err
}

// SyncReport says what a reconciliation did. Zone counts, in the hosts scope, banned addresses that are still on
// the whole zone because no custom rule had room or the custom rules failed (ErrZoneFallback); Why says why.
type SyncReport struct {
	Kept, Removed, Added, Young, Zone int
	Why                               string
}

// MinAge is how old a rule must be before reconciliation may remove it: a ban that is just being written to
// fail2ban's list is not an orphan.
const MinAge = 10 * time.Minute

// Sync makes the rules of one jail match the addresses fail2ban says are banned (BK-BAN10): rules of addresses
// that are no longer banned go (unless younger than MinAge), and banned addresses without a rule get one.
func (c *Client) Sync(ctx context.Context, jail, mode string, banned []netip.Addr, now time.Time) (SyncReport, error) {
	if !Modes[mode] {
		return SyncReport{}, errors.New("ban: mode must be block or managed_challenge")
	}
	if !jailRe.MatchString(jail) {
		return SyncReport{}, errors.New("ban: invalid jail name")
	}
	if len(c.Hosts) > 0 {
		return c.syncHosts(ctx, jail, mode, banned, now)
	}
	return c.syncZone(ctx, jail, mode, banned, now)
}

// syncZone is Sync with IP Access rules only: the zone scope, and the hosts scope when its custom rules fail.
func (c *Client) syncZone(ctx context.Context, jail, mode string, banned []netip.Addr, now time.Time) (SyncReport, error) {
	var rep SyncReport
	rules, err := c.Rules(ctx, nil, jail)
	if err != nil {
		return rep, err
	}
	want := map[netip.Addr]bool{}
	for _, a := range banned {
		want[a] = true
	}
	have := map[netip.Addr]bool{}
	for _, r := range rules {
		v, err := netip.ParseAddr(r.Value)
		if err == nil && want[v.Unmap()] {
			rep.Kept++
			have[v.Unmap()] = true
			continue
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
	for _, a := range banned {
		if have[a] {
			continue
		}
		if err := c.banZone(ctx, a, mode, jail); err != nil {
			return rep, err
		}
		rep.Added++
	}
	return rep, nil
}
