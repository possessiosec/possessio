// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"net/netip"
	"strconv"
	"strings"

	"possessio/sensor/internal/outbound"
)

// Step is one argument vector; MayFail marks a step whose failure only means
// "was not there" (removing what does not exist, creating what exists).
type Step struct {
	Argv    []string
	MayFail bool
}

// CheckStep must succeed and, when Marker is set, print a line ending with
// it (or, with Anywhere, containing it).
type CheckStep struct {
	Argv     []string
	Marker   string
	Anywhere bool
}

// EgressBackend renders the egress policy in its own chain or table on the
// output hook, apart from the inbound rules, so removing one never touches
// the other (BK-N211).
type EgressBackend interface {
	Name() string
	Paths() []string
	FiltersIPv6() bool
	InstallSteps(c egressCompiled) []Step
	RemoveSteps() []Step
	CheckSteps() []CheckStep
}

// Chain names (iptables limits a chain name to 28 characters).
const (
	EgressChain    = "POSSESSIO-FENCE-EGRESS"
	egressChainNew = "POSSESSIO-FENCE-EGRESS-NEW"
	// One logging chain per kind, so each kind has one rate limit: four
	// kinds at 1 line/s per family stay under 10 lines/s even with IPv6 (BK-N217).
	egressLogMeta   = "POSSESSIO-FENCE-EGRESS-M"
	egressLogDNS    = "POSSESSIO-FENCE-EGRESS-D"
	egressLogNewInt = "POSSESSIO-FENCE-EGRESS-I"
	egressLogBlock  = "POSSESSIO-FENCE-EGRESS-B"
	// EgressTable is the nft table.
	EgressTable = "possessio_fence_egress"
	// EgressNetshGroup names the Windows Firewall rules.
	EgressNetshGroup = "Possessio Fence Egress"
)

var egressLogChains = []struct{ chain, kind string }{
	{egressLogMeta, outbound.KindMetadata}, {egressLogDNS, outbound.KindDNS},
	{egressLogNewInt, outbound.KindNewInternal}, {egressLogBlock, outbound.KindBlock},
}

func logPrefix(kind string) string { return outbound.LogPrefix + kind + " " }

// dnsPorts are the proto/port pairs of name lookups.
var dnsPorts = []struct {
	proto string
	port  uint16
}{{"udp", 53}, {"tcp", 53}, {"tcp", 853}}

// IPTablesEgress renders the policy with iptables and ip6tables. The main
// chain is built under a temporary name and swapped in (jump inserted first,
// old jump removed, then renamed), so the host is never without a policy
// while it changes. An empty IP6Tables leaves IPv6 unfiltered, and the plan
// says so.
type IPTablesEgress struct {
	IPTables  string
	IP6Tables string
}

func (b IPTablesEgress) Name() string      { return "iptables" }
func (b IPTablesEgress) Paths() []string   { return nonEmpty(b.IPTables, b.IP6Tables) }
func (b IPTablesEgress) FiltersIPv6() bool { return b.IP6Tables != "" }

func (b IPTablesEgress) fams() []struct {
	bin string
	v4  bool
} {
	out := []struct {
		bin string
		v4  bool
	}{{b.IPTables, true}}
	if b.IP6Tables != "" {
		out = append(out, struct {
			bin string
			v4  bool
		}{b.IP6Tables, false})
	}
	return out
}

func fam(v4 bool, p netip.Prefix) bool { return p.Addr().Is4() == v4 }

func portArgs(proto string, port uint16) []string {
	var out []string
	if proto != "" {
		out = append(out, "-p", proto)
		if port != 0 {
			out = append(out, "--dport", strconv.Itoa(int(port)))
		}
	}
	return out
}

func (b IPTablesEgress) InstallSteps(c egressCompiled) []Step {
	var out []Step
	for _, f := range b.fams() {
		bin := f.bin
		s := func(mayFail bool, args ...string) {
			out = append(out, Step{Argv: append([]string{bin}, args...), MayFail: mayFail})
		}
		// Logging chains: fixed content, recreated in place. The main chain
		// always has its own verdict after jumping to them, so a moment with
		// an empty logging chain loses a log line, never a block.
		for _, lc := range egressLogChains {
			s(true, "-N", lc.chain)
			s(false, "-F", lc.chain)
			s(false, "-A", lc.chain, "-m", "conntrack", "--ctstate", "NEW", "-m", "limit", "--limit", "1/second", "--limit-burst", "5",
				"-j", "LOG", "--log-prefix", logPrefix(lc.kind), "--log-uid")
		}
		n := egressChainNew
		s(true, "-D", "OUTPUT", "-j", n) // leftover of an install that stopped half way
		s(true, "-F", n)
		s(true, "-X", n)
		s(false, "-N", n)
		a := func(args ...string) { s(false, append([]string{"-A", n}, args...)...) }
		a("-o", "lo", "-j", "RETURN")
		a("-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN")
		for _, e := range c.Fixed {
			if fam(f.v4, e.Prefix) {
				a(append(append([]string{"-d", e.Prefix.String()}, portArgs(e.Proto, e.Port)...), "-j", "RETURN")...)
			}
		}
		reject := func(match ...string) {
			a(append(append([]string{}, match...), "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset")...)
			a(append(append([]string{}, match...), "-j", "DROP")...)
		}
		for _, m := range c.Metadata {
			if fam(f.v4, m) {
				a("-d", m.String(), "-j", egressLogMeta)
				reject("-d", m.String())
			}
		}
		for _, d := range dnsPorts {
			a("-p", d.proto, "--dport", strconv.Itoa(int(d.port)), "-j", egressLogDNS)
			if d.proto == "tcp" {
				a("-p", "tcp", "--dport", strconv.Itoa(int(d.port)), "-j", "REJECT", "--reject-with", "tcp-reset")
			} else {
				a("-p", d.proto, "--dport", strconv.Itoa(int(d.port)), "-j", "DROP")
			}
		}
		for _, e := range c.Allow {
			if fam(f.v4, e.Prefix) {
				a(append(append([]string{"-d", e.Prefix.String()}, portArgs(e.Proto, e.Port)...), "-j", "RETURN")...)
			}
		}
		for _, p := range c.Internal {
			if !fam(f.v4, p) {
				continue
			}
			a("-d", p.String(), "-j", egressLogNewInt)
			if c.InternalOpen {
				a("-d", p.String(), "-j", "RETURN")
			} else {
				reject("-d", p.String())
			}
		}
		a("-j", egressLogBlock)
		a("-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset")
		a("-j", "DROP")
		// Swap: the new chain takes effect before the old one leaves.
		s(false, "-I", "OUTPUT", "1", "-j", n)
		s(true, "-D", "OUTPUT", "-j", EgressChain)
		s(true, "-F", EgressChain)
		s(true, "-X", EgressChain)
		s(false, "-E", n, EgressChain)
	}
	return out
}

func (b IPTablesEgress) RemoveSteps() []Step {
	var out []Step
	for _, bin := range b.Paths() {
		for _, ch := range []string{EgressChain, egressChainNew} {
			out = append(out, Step{Argv: []string{bin, "-D", "OUTPUT", "-j", ch}, MayFail: true},
				Step{Argv: []string{bin, "-F", ch}, MayFail: true}, Step{Argv: []string{bin, "-X", ch}, MayFail: true})
		}
		for _, lc := range egressLogChains {
			out = append(out, Step{Argv: []string{bin, "-F", lc.chain}, MayFail: true}, Step{Argv: []string{bin, "-X", lc.chain}, MayFail: true})
		}
	}
	return out
}

func (b IPTablesEgress) CheckSteps() []CheckStep {
	var out []CheckStep
	for _, bin := range b.Paths() {
		out = append(out, CheckStep{Argv: []string{bin, "-S", "OUTPUT"}, Marker: "-j " + EgressChain},
			CheckStep{Argv: []string{bin, "-S", EgressChain}, Marker: "-A " + EgressChain + " -j DROP"})
	}
	return out
}

// NFTEgress renders the policy as one table inet possessio_fence_egress with
// a base chain on the output hook, replaced in a single nft transaction
// (add, delete and recreate in one command line), so there is never a
// moment without it. accept ends only this table's chain.
type NFTEgress struct{ Path string }

func (b NFTEgress) Name() string      { return "nft" }
func (b NFTEgress) Paths() []string   { return []string{b.Path} }
func (b NFTEgress) FiltersIPv6() bool { return true }

func nftDaddr(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "ip daddr " + p.String()
	}
	return "ip6 daddr " + p.String()
}

func nftPort(proto string, port uint16) string {
	switch {
	case proto == "":
		return ""
	case port == 0:
		return " meta l4proto " + proto
	}
	return " " + proto + " dport " + strconv.Itoa(int(port))
}

func nftLog(kind string) string {
	return "ct state new limit rate 1/second burst 5 packets log prefix \"" + logPrefix(kind) + "\" flags skuid"
}

func (b NFTEgress) InstallSteps(c egressCompiled) []Step {
	t := "inet " + EgressTable
	var cmds []string
	add := func(rule string) { cmds = append(cmds, "add rule "+t+" output "+rule) }
	cmds = append(cmds, "add table "+t, "delete table "+t, "add table "+t,
		"add chain "+t+" output { type filter hook output priority 0 ; policy accept ; }")
	add("oif lo accept")
	add("ct direction reply accept")
	for _, e := range c.Fixed {
		add(nftDaddr(e.Prefix) + nftPort(e.Proto, e.Port) + " accept")
	}
	block := func(match, kind string) {
		add(match + " " + nftLog(kind))
		add(match + " meta l4proto tcp reject with tcp reset")
		add(match + " drop")
	}
	for _, m := range c.Metadata {
		block(nftDaddr(m), outbound.KindMetadata)
	}
	for _, d := range dnsPorts {
		block(d.proto+" dport "+strconv.Itoa(int(d.port)), outbound.KindDNS)
	}
	for _, e := range c.Allow {
		add(nftDaddr(e.Prefix) + nftPort(e.Proto, e.Port) + " accept")
	}
	for _, p := range c.Internal {
		if c.InternalOpen {
			add(nftDaddr(p) + " " + nftLog(outbound.KindNewInternal))
			add(nftDaddr(p) + " accept")
		} else {
			block(nftDaddr(p), outbound.KindNewInternal)
		}
	}
	add(nftLog(outbound.KindBlock))
	add("meta l4proto tcp reject with tcp reset")
	add("drop")
	return []Step{{Argv: []string{b.Path, strings.Join(cmds, " ; ")}}}
}

func (b NFTEgress) RemoveSteps() []Step {
	return []Step{{Argv: []string{b.Path, "delete", "table", "inet", EgressTable}, MayFail: true}}
}

func (b NFTEgress) CheckSteps() []CheckStep {
	return []CheckStep{{Argv: []string{b.Path, "list", "table", "inet", EgressTable}, Marker: logPrefix(outbound.KindBlock), Anywhere: true}}
}

// NetshEgress uses Windows Firewall outbound block rules in the group
// "Possessio Fence Egress". Block rules win over allow rules there, so an
// allow list cannot be written as allows; the policy is rendered as blocks
// of the complement, by address only: metadata, name lookups to anything
// but the resolvers, and every address outside the allowed and fixed ones
// (and outside the internal ranges in normal). Ports of allowed destinations
// are not enforced on Windows; the plan lists the commands.
type NetshEgress struct{ Path string }

func (b NetshEgress) Name() string      { return "netsh" }
func (b NetshEgress) Paths() []string   { return []string{b.Path} }
func (b NetshEgress) FiltersIPv6() bool { return true }

func netshRule(n int) string { return "name=" + EgressNetshGroup + " " + strconv.Itoa(n) }

func (b NetshEgress) InstallSteps(c egressCompiled) []Step {
	out := b.RemoveSteps()
	add := func(n int, args ...string) {
		out = append(out, Step{Argv: append([]string{b.Path, "advfirewall", "firewall", "add", "rule", netshRule(n), "dir=out", "action=block"}, args...)})
	}
	if len(c.Metadata) > 0 {
		var ms []string
		for _, m := range c.Metadata {
			ms = append(ms, m.String())
		}
		add(1, "remoteip="+strings.Join(ms, ","))
	}
	var res []netip.Prefix
	for _, r := range c.Resolvers {
		res = append(res, netip.PrefixFrom(r, r.BitLen()))
	}
	add(2, "protocol=UDP", "remoteport=53", "remoteip="+strings.Join(Complement(res), ","))
	add(3, "protocol=TCP", "remoteport=53,853", "remoteip="+strings.Join(Complement(res), ","))
	var keep []netip.Prefix
	for _, e := range append(append([]egressEntry{}, c.Fixed...), c.Allow...) {
		keep = append(keep, e.Prefix)
	}
	if c.InternalOpen {
		keep = append(keep, c.Internal...)
	}
	add(4, "remoteip="+strings.Join(Complement(keep), ","))
	return out
}

func (b NetshEgress) RemoveSteps() []Step {
	var out []Step
	for n := 1; n <= 4; n++ {
		out = append(out, Step{Argv: []string{b.Path, "advfirewall", "firewall", "delete", "rule", netshRule(n)}, MayFail: true})
	}
	return out
}

func (b NetshEgress) CheckSteps() []CheckStep {
	return []CheckStep{{Argv: []string{b.Path, "advfirewall", "firewall", "show", "rule", netshRule(4)}}}
}
