// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// MaxSources is the most networks one rule may allow (BK-N114).
const MaxSources = 64

// forbidden ports are never fenced, even if listed locally: remote
// administration must survive a mistake (BK-N114).
var forbidden = map[uint16]bool{22: true, 3389: true, 5985: true, 5986: true}

// Normalized is a rule after parsing: numbers and prefixes only.
type Normalized struct {
	Port     uint16
	prefixes []netip.Prefix
}

// Allow returns the allowed networks in canonical form.
func (n Normalized) Allow() []string {
	out := make([]string, len(n.prefixes))
	for i, p := range n.prefixes {
		out[i] = p.String()
	}
	return out
}

func (n Normalized) v4() []string { return n.family(true) }
func (n Normalized) v6() []string { return n.family(false) }

func (n Normalized) family(v4 bool) []string {
	var out []string
	for _, p := range n.prefixes {
		if p.Addr().Is4() == v4 {
			out = append(out, p.String())
		}
	}
	return out
}

func (n Normalized) key() string {
	return strconv.Itoa(int(n.Port)) + "|" + strings.Join(n.Allow(), ",")
}

// normalize parses a rule. It does not check the local port list.
func normalize(r Rule) (Normalized, error) {
	if r.Proto != "tcp" {
		return Normalized{}, errors.New("only tcp")
	}
	if r.Port == 0 || forbidden[r.Port] {
		return Normalized{}, errors.New("forbidden port")
	}
	if len(r.Allow) == 0 || len(r.Allow) > MaxSources {
		return Normalized{}, errors.New("between 1 and 64 sources")
	}
	seen := map[netip.Prefix]bool{}
	n := Normalized{Port: r.Port}
	for _, s := range r.Allow {
		var p netip.Prefix
		if strings.Contains(s, "/") {
			pp, err := netip.ParsePrefix(s)
			if err != nil {
				return Normalized{}, errors.New("bad prefix")
			}
			p = pp
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return Normalized{}, errors.New("bad address")
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return Normalized{}, errors.New("mapped or zoned address")
		}
		p = p.Masked()
		if p.Bits() == 0 {
			return Normalized{}, errors.New("a /0 allows everyone")
		}
		if !seen[p] {
			seen[p] = true
			n.prefixes = append(n.prefixes, p)
		}
	}
	sort.Slice(n.prefixes, func(i, j int) bool {
		if c := n.prefixes[i].Addr().Compare(n.prefixes[j].Addr()); c != 0 {
			return c < 0
		}
		return n.prefixes[i].Bits() < n.prefixes[j].Bits()
	})
	return n, nil
}

func (n Normalized) allows(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, p := range n.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for k := 0; k < 8; k++ {
			if i*8+k >= bits {
				b[i] |= 0x80 >> k
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

type span struct{ lo, hi netip.Addr }

// Complement returns, per family, the address ranges outside the allowed
// prefixes and loopback, as "first-last" strings (for netsh remoteip).
func Complement(prefixes []netip.Prefix) []string {
	var out []string
	for _, fam := range []struct {
		lo, hi netip.Addr
		loop   netip.Prefix
	}{
		{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255"), netip.MustParsePrefix("127.0.0.0/8")},
		{netip.MustParseAddr("::"), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), netip.MustParsePrefix("::1/128")},
	} {
		ex := []span{{fam.loop.Addr(), lastAddr(fam.loop)}}
		for _, p := range prefixes {
			if p.Addr().Is4() == fam.lo.Is4() {
				p = p.Masked()
				ex = append(ex, span{p.Addr(), lastAddr(p)})
			}
		}
		sort.Slice(ex, func(i, j int) bool { return ex[i].lo.Less(ex[j].lo) })
		cur, done := fam.lo, false
		for _, s := range ex {
			if done {
				break
			}
			if cur.Less(s.lo) {
				out = append(out, cur.String()+"-"+s.lo.Prev().String())
			}
			if !s.hi.Less(cur) {
				if s.hi == fam.hi {
					done = true
				} else {
					cur = s.hi.Next()
				}
			}
		}
		if !done {
			out = append(out, cur.String()+"-"+fam.hi.String())
		}
	}
	return out
}
