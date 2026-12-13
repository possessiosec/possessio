// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Log prefixes the fence writes (BK-N217). Each LOG rule is rate limited in
// the firewall; the kinds tell why the packet matched.
const (
	LogPrefix       = "possessio-egress-"
	KindBlock       = "block"  // not allowed by the policy
	KindMetadata    = "meta"   // cloud metadata address
	KindDNS         = "dns"    // name lookup to a resolver that is not configured
	KindNewInternal = "newint" // internal, never seen: allowed in normal, blocked in paranoia
)

// Blocked is one aggregated line of the console's blocked attempts (BK-N250).
type Blocked struct {
	Kind  string    `json:"kind"`
	Dst   string    `json:"dst"`
	Port  uint16    `json:"port"`
	Proto string    `json:"proto"`
	UID   string    `json:"uid,omitempty"` // the account, when the firewall logged it
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// ParseLog reads one kernel log line written by the fence's LOG or nft log
// rule. Anything else is not ours and gives ok=false.
func ParseLog(line string) (kind string, dst netip.Addr, port uint16, proto, uid string, ok bool) {
	i := strings.Index(line, LogPrefix)
	if i < 0 {
		return "", netip.Addr{}, 0, "", "", false
	}
	rest := line[i+len(LogPrefix):]
	j := strings.IndexAny(rest, " :")
	if j <= 0 {
		return "", netip.Addr{}, 0, "", "", false
	}
	kind = rest[:j]
	switch kind {
	case KindBlock, KindMetadata, KindDNS, KindNewInternal:
	default:
		return "", netip.Addr{}, 0, "", "", false
	}
	for _, f := range strings.Fields(rest[j:]) {
		k, v, found := strings.Cut(f, "=")
		if !found {
			continue
		}
		switch k {
		case "DST":
			if a, err := netip.ParseAddr(v); err == nil {
				dst = a.Unmap().WithZone("")
			}
		case "DPT":
			if p, err := strconv.ParseUint(v, 10, 16); err == nil {
				port = uint16(p)
			}
		case "PROTO":
			proto = strings.ToLower(v)
		case "UID":
			if _, err := strconv.ParseUint(v, 10, 32); err == nil {
				uid = v
			}
		}
	}
	if !dst.IsValid() || proto == "" {
		return "", netip.Addr{}, 0, "", "", false
	}
	return kind, dst, port, proto, uid, true
}

// BlockedLog aggregates log lines between two shipments, bounded.
type BlockedLog struct {
	m       map[string]*Blocked
	Dropped int
}

// MaxBlocked distinct lines per shipment; the rest is counted in Dropped.
const MaxBlocked = 256

// Add one log line at time now; returns whether it was one of the fence's.
func (b *BlockedLog) Add(line string, now time.Time) bool {
	kind, dst, port, proto, uid, ok := ParseLog(line)
	if !ok {
		return false
	}
	if b.m == nil {
		b.m = map[string]*Blocked{}
	}
	k := kind + "|" + proto + "|" + netip.AddrPortFrom(dst, port).String() + "|" + uid
	e := b.m[k]
	if e == nil {
		if len(b.m) >= MaxBlocked {
			b.Dropped++
			return true
		}
		e = &Blocked{Kind: kind, Dst: dst.String(), Port: port, Proto: proto, UID: uid, First: now}
		b.m[k] = e
	}
	e.Count++
	e.Last = now
	return true
}

// Take returns and clears the aggregate, the most frequent first.
func (b *BlockedLog) Take() []Blocked {
	out := make([]Blocked, 0, len(b.m))
	for _, e := range b.m {
		out = append(out, *e)
	}
	b.m = nil
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Dst+strconv.Itoa(int(out[i].Port)) < out[j].Dst+strconv.Itoa(int(out[j].Port))
	})
	return out
}
