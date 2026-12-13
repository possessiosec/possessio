// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package ban turns a fail2ban ban into a block at Cloudflare and takes it away on unban (S-0052). It also renders
// the fail2ban and nginx files from ban.env, so the console, the server script (deploy/container/ban.sh) and the
// helper (possessio-cfban) apply one set of rules.
package ban

import (
	_ "embed"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

//go:embed cloudflare-ips.txt
var cloudflareList string

// CloudflareRanges are the address ranges Cloudflare publishes for its edge (BK-BAN05): the list updated on the
// server when the process loaded one (UseCloudflareRanges, BK-BAN25), otherwise the one embedded at release. They are trusted as the
// peer that tells the client address, and they are never banned.
func CloudflareRanges() []netip.Prefix {
	rangesMu.RLock()
	over := cloudflareOver
	rangesMu.RUnlock()
	if over != nil {
		return append([]netip.Prefix(nil), over...)
	}
	p, err := ParsePrefixList(cloudflareList, "\n")
	if err != nil {
		panic("ban: embedded Cloudflare list: " + err.Error())
	}
	return p
}

// ParsePrefixList reads CIDRs separated by sep; empty items and lines starting with # are skipped. Every prefix must
// be in canonical form (no host bits), so what is written is exactly what is trusted.
func ParsePrefixList(text, sep string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(text, sep) {
		item = strings.TrimSpace(item)
		if item == "" || strings.HasPrefix(item, "#") {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("cidr %q: invalid", item)
		}
		if p.Masked() != p || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return nil, fmt.Errorf("cidr %q: not canonical", item)
		}
		out = append(out, p)
	}
	return out, nil
}

// alwaysSpared are never banned, whatever the configuration says: they belong to this host, the private network or
// nobody (BK-BAN04).
var alwaysSpared = mustPrefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")

func mustPrefixes(s ...string) []netip.Prefix {
	p, err := ParsePrefixList(strings.Join(s, ","), ",")
	if err != nil {
		panic(err)
	}
	return p
}

// ErrSpared is returned for an address that must never be banned.
var ErrSpared = errors.New("ban: address is never banned")

// Target checks the address fail2ban hands over before anything reaches Cloudflare (BK-BAN04): one IPv4 or IPv6
// host address in plain form, public, outside Cloudflare's own ranges and outside spared. An IPv4-mapped IPv6
// address is read as the IPv4 one.
func Target(s string, spared []netip.Prefix) (netip.Addr, error) {
	if len(s) == 0 || len(s) > 45 || strings.ContainsAny(s, "%/ ") {
		return netip.Addr{}, errors.New("ban: not an address")
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errors.New("ban: not an address")
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() {
		return netip.Addr{}, ErrSpared
	}
	for _, set := range [][]netip.Prefix{alwaysSpared, CloudflareRanges(), spared} {
		for _, p := range set {
			if p.Contains(a) {
				return netip.Addr{}, ErrSpared
			}
		}
	}
	return a, nil
}
