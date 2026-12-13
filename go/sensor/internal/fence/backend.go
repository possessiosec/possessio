// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package fence

import (
	"strconv"
	"strings"
)

// Runner runs one argument vector, never through a shell.
type Runner interface {
	Run(argv []string) ([]byte, error)
}

// Backend turns a rule into firewall commands (BK-N119). Every rule lives
// in its own chain, table or named rule per port, so removing it never
// touches anything the fence did not create.
type Backend interface {
	Name() string
	Paths() []string
	ApplyCmds(r Normalized) [][]string
	RemoveCmds(port uint16) [][]string
	// CheckCmds must all succeed, and their output contain Marker, for the
	// rule to be present.
	CheckCmds(port uint16) [][]string
	Marker(port uint16) string
}

// IPTables uses iptables and ip6tables with a chain POSSESSIO-FENCE-<port>
// jumped from the first position of INPUT (CentOS 6 and other hosts
// without nft). An empty IP6Tables leaves IPv6 alone.
type IPTables struct {
	IPTables  string
	IP6Tables string
}

func chain(port uint16) string { return "POSSESSIO-FENCE-" + strconv.Itoa(int(port)) }

func (b IPTables) Name() string { return "iptables" }

func (b IPTables) Paths() []string { return nonEmpty(b.IPTables, b.IP6Tables) }

func (b IPTables) fams(r Normalized) []struct {
	bin  string
	srcs []string
} {
	out := []struct {
		bin  string
		srcs []string
	}{{b.IPTables, r.v4()}}
	if b.IP6Tables != "" {
		out = append(out, struct {
			bin  string
			srcs []string
		}{b.IP6Tables, r.v6()})
	}
	return out
}

func (b IPTables) ApplyCmds(r Normalized) [][]string {
	c, p := chain(r.Port), strconv.Itoa(int(r.Port))
	var out [][]string
	for _, f := range b.fams(r) {
		out = append(out, []string{f.bin, "-N", c}, []string{f.bin, "-A", c, "-i", "lo", "-j", "RETURN"})
		for _, s := range f.srcs {
			out = append(out, []string{f.bin, "-A", c, "-s", s, "-j", "RETURN"})
		}
		out = append(out, []string{f.bin, "-A", c, "-j", "DROP"},
			[]string{f.bin, "-I", "INPUT", "1", "-p", "tcp", "--dport", p, "-j", c})
	}
	return out
}

func (b IPTables) RemoveCmds(port uint16) [][]string {
	c, p := chain(port), strconv.Itoa(int(port))
	var out [][]string
	for _, bin := range b.Paths() {
		out = append(out, []string{bin, "-D", "INPUT", "-p", "tcp", "--dport", p, "-j", c},
			[]string{bin, "-F", c}, []string{bin, "-X", c})
	}
	return out
}

func (b IPTables) CheckCmds(port uint16) [][]string {
	var out [][]string
	for _, bin := range b.Paths() {
		out = append(out, []string{bin, "-S", "INPUT"})
	}
	return out
}

func (b IPTables) Marker(port uint16) string { return "-j " + chain(port) }

// NFT uses one table inet possessio_fence_<port> with a base chain on the
// input hook; its accept ends only this chain, so other tables still apply.
type NFT struct{ Path string }

func table(port uint16) string { return "possessio_fence_" + strconv.Itoa(int(port)) }

func (b NFT) Name() string    { return "nft" }
func (b NFT) Paths() []string { return []string{b.Path} }

func (b NFT) ApplyCmds(r Normalized) [][]string {
	t, p := table(r.Port), strconv.Itoa(int(r.Port))
	rule := func(xs ...string) []string {
		return append([]string{b.Path, "add", "rule", "inet", t, "input", "tcp", "dport", p}, xs...)
	}
	out := [][]string{
		{b.Path, "add", "table", "inet", t},
		{b.Path, "add", "chain", "inet", t, "input", "{", "type", "filter", "hook", "input", "priority", "-10", ";", "policy", "accept", ";", "}"},
		rule("iif", "lo", "accept"),
	}
	if s := r.v4(); len(s) > 0 {
		out = append(out, rule(append(append([]string{"ip", "saddr", "{"}, set(s)...), "}", "accept")...))
	}
	if s := r.v6(); len(s) > 0 {
		out = append(out, rule(append(append([]string{"ip6", "saddr", "{"}, set(s)...), "}", "accept")...))
	}
	return append(out, rule("drop"))
}

func set(s []string) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = x
		if i < len(s)-1 {
			out[i] += ","
		}
	}
	return out
}

func (b NFT) RemoveCmds(port uint16) [][]string {
	return [][]string{{b.Path, "delete", "table", "inet", table(port)}}
}

func (b NFT) CheckCmds(port uint16) [][]string {
	return [][]string{{b.Path, "list", "table", "inet", table(port)}}
}

func (b NFT) Marker(port uint16) string { return "" }

// Netsh uses one Windows Firewall block rule named "Possessio Fence <port>"
// for the complement of the allowed sources: block rules win over allow
// rules, so the existing allow rule keeps serving the gate.
type Netsh struct{ Path string }

func ruleName(port uint16) string { return "name=Possessio Fence " + strconv.Itoa(int(port)) }

func (b Netsh) Name() string                      { return "netsh" }
func (b Netsh) Paths() []string                   { return []string{b.Path} }
func (b Netsh) ApplyCmds(r Normalized) [][]string { return NetshCmds(b.Path, r) }

// NetshCmds returns the netsh commands for a rule.
func NetshCmds(path string, r Normalized) [][]string {
	return [][]string{{path, "advfirewall", "firewall", "add", "rule", ruleName(r.Port), "dir=in", "action=block",
		"protocol=TCP", "localport=" + strconv.Itoa(int(r.Port)), "remoteip=" + strings.Join(Complement(r.prefixes), ",")}}
}

func (b Netsh) RemoveCmds(port uint16) [][]string {
	return [][]string{{b.Path, "advfirewall", "firewall", "delete", "rule", ruleName(port)}}
}

func (b Netsh) CheckCmds(port uint16) [][]string {
	return [][]string{{b.Path, "advfirewall", "firewall", "show", "rule", ruleName(port)}}
}

func (b Netsh) Marker(port uint16) string { return "" }

func nonEmpty(xs ...string) []string {
	var out []string
	for _, x := range xs {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}
