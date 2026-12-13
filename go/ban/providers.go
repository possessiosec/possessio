// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ban

// A provider in front of the edge (CDN, DDoS and first WAF), generic, Cloudflare first (BK-BAN23..BAN27): the
// address ranges it publishes, kept up to date on the server, decide who may connect to the edge and whose
// X-Forwarded-For is believed. A list that comes back wrong is never applied: it must parse, stay inside sane sizes,
// carry no private or reserved range, and not drop most of what was trusted before.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Provider is one service that can sit in front of the edge.
type Provider struct {
	Name    string   // key used in apps.env and on the command line
	Label   string   // shown to people
	URLs    []string // official lists, plain text, one CIDR per line
	Header  string   // header the provider writes with the client address (nginx real_ip_header)
	Hops    int      // X-Forwarded-For entries the provider adds (the edge trusts this many from the right)
	MinBits [2]int   // narrowest accepted prefix width: IPv4, IPv6
}

// Providers are the services the console offers. Others go through "proxies" with their ranges typed in.
var Providers = map[string]Provider{
	"cloudflare": {
		Name: "cloudflare", Label: "Cloudflare",
		URLs:   []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"},
		Header: "CF-Connecting-IP", Hops: 1, MinBits: [2]int{8, 16},
	},
}

// RangesDir keeps the lists updated on the server, one file per provider.
const RangesDir = "/etc/possessio/providers"

// RangesPath is the updated list of a provider on the server.
func RangesPath(provider string) string { return filepath.Join(RangesDir, provider+"-ips.txt") }

var (
	rangesMu       sync.RWMutex
	cloudflareOver []netip.Prefix
)

// UseCloudflareRanges replaces the embedded list with an updated one for this process (possessio-cfban -ranges).
func UseCloudflareRanges(p []netip.Prefix) {
	rangesMu.Lock()
	defer rangesMu.Unlock()
	cloudflareOver = append([]netip.Prefix(nil), p...)
}

// CheckRanges applies the rules every provider list must pass (BK-BAN24): 1..64 ranges per family, none wider than
// MinBits, none inside a private, loopback, link-local, CGNAT, multicast or reserved range, none repeated.
func CheckRanges(pv Provider, ps []netip.Prefix) error {
	var n4, n6 int
	seen := map[netip.Prefix]bool{}
	for _, p := range ps {
		if seen[p] {
			return fmt.Errorf("ranges: %s repeated", p)
		}
		seen[p] = true
		if p.Addr().Is4() {
			n4++
			if p.Bits() < pv.MinBits[0] {
				return fmt.Errorf("ranges: %s wider than /%d", p, pv.MinBits[0])
			}
		} else {
			n6++
			if p.Bits() < pv.MinBits[1] {
				return fmt.Errorf("ranges: %s wider than /%d", p, pv.MinBits[1])
			}
		}
		for _, s := range alwaysSpared {
			if s.Overlaps(p) {
				return fmt.Errorf("ranges: %s overlaps the reserved range %s", p, s)
			}
		}
	}
	if n4 < 1 || n4 > 64 || n6 > 64 {
		return fmt.Errorf("ranges: %d IPv4 and %d IPv6 ranges (expected 1..64 and 0..64)", n4, n6)
	}
	return nil
}

// RangesDiff says what changes from one list to the next.
type RangesDiff struct{ Added, Removed []netip.Prefix }

// Diff compares two lists.
func Diff(old, cur []netip.Prefix) RangesDiff {
	in := func(l []netip.Prefix) map[netip.Prefix]bool {
		m := map[netip.Prefix]bool{}
		for _, p := range l {
			m[p] = true
		}
		return m
	}
	o, c := in(old), in(cur)
	var d RangesDiff
	for _, p := range cur {
		if !o[p] {
			d.Added = append(d.Added, p)
		}
	}
	for _, p := range old {
		if !c[p] {
			d.Removed = append(d.Removed, p)
		}
	}
	return d
}

// ErrShrink means the new list drops more than half of the ranges trusted before. It is held back for a person to look
// at (an outage or a tampered answer looks like this), never applied by the timer (BK-BAN25).
var ErrShrink = errors.New("ranges: the new list drops more than half of the current ranges; not applied")

// AcceptUpdate decides whether a fetched list replaces the current one.
func AcceptUpdate(pv Provider, old, cur []netip.Prefix, force bool) (RangesDiff, error) {
	if err := CheckRanges(pv, cur); err != nil {
		return RangesDiff{}, err
	}
	d := Diff(old, cur)
	if !force && len(old) > 0 && 2*len(d.Removed) > len(old) {
		return d, ErrShrink
	}
	return d, nil
}

// FetchRanges reads the provider's official lists over HTTPS (BK-BAN24): every URL must answer 200 within the
// context, at most 64 KiB each, and parse as canonical CIDRs. No redirect is followed.
func FetchRanges(ctx context.Context, hc *http.Client, pv Provider) ([]netip.Prefix, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var out []netip.Prefix
	for _, u := range pv.URLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "text/plain")
		resp, err := c.Do(req)
		if err != nil {
			return nil, fmt.Errorf("ranges: %s unreachable", u)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || len(raw) > 64<<10 {
			return nil, fmt.Errorf("ranges: %s answered %d", u, resp.StatusCode)
		}
		ps, err := ParsePrefixList(string(raw), "\n")
		if err != nil {
			return nil, fmt.Errorf("ranges: %s: %v", u, err)
		}
		out = append(out, ps...)
	}
	return out, CheckRanges(pv, out)
}

// RenderRanges writes a list file: a header that says where it came from, then IPv4 and IPv6 ranges, sorted.
func RenderRanges(pv Provider, ps []netip.Prefix, at time.Time) string {
	s := append([]netip.Prefix(nil), ps...)
	sort.Slice(s, func(i, j int) bool {
		if s[i].Addr().Is4() != s[j].Addr().Is4() {
			return s[i].Addr().Is4()
		}
		if c := s[i].Addr().Compare(s[j].Addr()); c != 0 {
			return c < 0
		}
		return s[i].Bits() < s[j].Bits()
	})
	var b strings.Builder
	fmt.Fprintf(&b, "# Faixas publicadas por %s (%s), atualizadas em %s pelo possessio-cfban ranges update.\n",
		pv.Label, strings.Join(pv.URLs, " "), at.UTC().Format(time.RFC3339))
	for _, p := range s {
		b.WriteString(p.String() + "\n")
	}
	return b.String()
}

// LoadRanges reads an updated list file and checks it; a missing file returns nil with no error (the embedded list
// is used).
func LoadRanges(pv Provider, path string) ([]netip.Prefix, error) {
	path = filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil // nothing updated yet
	}
	if err != nil {
		return nil, errors.New("ranges: directory unreadable")
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("ranges: list unreadable")
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		return nil, errors.New("ranges: list unreadable")
	}
	ps, err := ParsePrefixList(string(raw), "\n")
	if err != nil {
		return nil, err
	}
	return ps, CheckRanges(pv, ps)
}
