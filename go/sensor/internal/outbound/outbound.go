// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package outbound learns, without privileges, which destinations the host
// itself connects to (host-containment.md §3, BK-N200..N205), and reads the
// fence's rate-limited log lines of blocked attempts (BK-N217). It enforces
// nothing and accepts no command: the learned set is a proposal that an
// operator signs and the fence applies.
//
// The classification of addresses (internal, cloud metadata, internet) is
// shared with the fence, so that what the sensor proposes and what the fence
// enforces use the same ranges.
package outbound

import (
	"bufio"
	"io"
	"net/netip"
	"sort"
	"strings"

	"possessio/sensor/internal/netconn"
)

// Classes of a destination (BK-N203, §4).
const (
	ClassLoopback = "loopback"
	ClassInternal = "internal"
	ClassMetadata = "metadata"
	ClassInternet = "internet"
)

// MetadataDefault are the cloud instance metadata addresses that are always
// blocked unless the operator declares the host needs them (§4): AWS, GCP,
// Azure, Oracle, OpenStack and DigitalOcean (169.254.169.254), AWS over IPv6
// (fd00:ec2::254), the AWS container credentials endpoint (169.254.170.2),
// Alibaba (100.100.100.200) and the Azure platform address (168.63.129.16).
var MetadataDefault = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"),
	netip.MustParsePrefix("169.254.170.2/32"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

// Internal are the ranges learned by address (BK-N203): RFC 1918, RFC 4193
// and link-local. Metadata addresses inside them are carved out first.
var Internal = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Classify places one address. metadata nil means MetadataDefault.
func Classify(a netip.Addr, metadata []netip.Prefix) string {
	a = a.Unmap().WithZone("")
	if metadata == nil {
		metadata = MetadataDefault
	}
	switch {
	case a.IsLoopback() || a.IsUnspecified():
		return ClassLoopback
	case contains(metadata, a):
		return ClassMetadata
	case contains(Internal, a):
		return ClassInternal
	}
	return ClassInternet
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IsDNSPort reports the ports of name lookups (53) and DNS over TLS (853),
// which go only to the configured resolvers (§4).
func IsDNSPort(p uint16) bool { return p == 53 || p == 853 }

// Obs is one outbound connection seen in a sample.
type Obs struct {
	Addr  netip.Addr
	Port  uint16
	Proto string
	Exe   string // empty when the owner could not be read
}

// FromConns keeps the connections this host opened: established, not to
// loopback, whose local port is not a listening one. listen nil (unknown)
// keeps nothing, because a direction that cannot be told must not teach.
// exe maps socket inodes to executables (sockowner.Lookup), may be nil.
func FromConns(conns []netconn.Conn, listen map[uint16]bool, exe map[uint64]string) []Obs {
	if listen == nil {
		return nil
	}
	var out []Obs
	for _, c := range conns {
		ra := c.Remote.Addr().Unmap()
		if ra.IsLoopback() || c.Local.Addr().Unmap().IsLoopback() || listen[c.Local.Port()] || c.Remote.Port() == 0 {
			continue
		}
		out = append(out, Obs{Addr: ra, Port: c.Remote.Port(), Proto: "tcp", Exe: exe[c.Inode]})
	}
	return out
}

// Resolvers reads the nameserver lines of a resolv.conf. Only addresses; a
// malformed line is skipped.
func Resolvers(r io.Reader) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, a.Unmap().WithZone(""))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}
