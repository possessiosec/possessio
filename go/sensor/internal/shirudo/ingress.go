// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package shirudo

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
)

// Ingress lock (BK-SL30..BK-SL35): only loopback, the edge and the
// administrative sources reach the application ports. In observation the
// other sources are logged and counted and still pass; in block they are
// dropped, established connections included (they are the bypass). The lock
// is netfilter in both levels: eBPF observation (Tetragon) cannot drop a
// packet, and netfilter runs on the legacy kernels too. HTTP content is never
// inspected here; that stays with the edge.

// IngressTable is the nft table of a subject; the tracer touches no other.
func IngressTable(subject string) string {
	return "possessio_legado_in_" + strings.ReplaceAll(subject, "-", "_")
}

// IngressChain is the iptables chain of a subject and port.
func IngressChain(subject string, port uint16) string {
	c := "PSL-" + strings.ToUpper(subject)
	if len(c) > 22 {
		c = c[:22]
	}
	return c + "-" + strconv.Itoa(int(port)) // iptables chain names: at most 28 characters
}

// LogPrefix marks the would-be refusals in the kernel log.
func LogPrefix(subject string) string { return "possessio-legado-in " }

func allowed(in *Ingress) (v4, v6 []string) {
	for _, list := range [][]string{in.Edge, in.Admin} {
		for _, s := range list {
			p, err := ParsePrefix(s)
			if err != nil {
				continue
			}
			if p.Addr().Is4() {
				v4 = append(v4, p.String())
			} else {
				v6 = append(v6, p.String())
			}
		}
	}
	return uniq(v4), uniq(v6)
}

// CheckLockout refuses a block that would cut the edge (BK-SL33): the edge
// must have been seen connecting during observation, unless the operator
// accepts it explicitly.
func CheckLockout(in *Ingress, acceptUnseen bool) error {
	if in == nil {
		return nil
	}
	if acceptUnseen {
		return nil
	}
	for _, s := range in.Seen {
		a, err := ParsePrefix(s)
		if err != nil {
			continue
		}
		for _, e := range in.Edge {
			ep, err := ParsePrefix(e)
			if err == nil && ep.Contains(a.Addr()) {
				return nil
			}
		}
	}
	return errors.New("ingress: the edge was never seen connecting during observation; block would cut it " +
		"(check the edge address, NAT, or pass --accept-unseen-edge)")
}

// LiveSources reads /proc/net/tcp and /proc/net/tcp6 (the current network
// namespace) and returns, as host prefixes, the remote ends of the established
// connections to the locked ports. Unparsable lines are skipped.
func LiveSources(tcp4, tcp6 []byte, ports []uint16) []string {
	want := map[uint64]bool{}
	for _, p := range ports {
		want[uint64(p)] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, table := range [][]byte{tcp4, tcp6} {
		for _, line := range strings.Split(string(table), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != "01" { // 01 = ESTABLISHED
				continue
			}
			_, lport, ok1 := procAddr(f[1])
			raddr, _, ok2 := procAddr(f[2])
			if !ok1 || !ok2 || !want[lport] {
				continue
			}
			pf := netip.PrefixFrom(raddr, raddr.BitLen()).String()
			if !seen[pf] {
				seen[pf] = true
				out = append(out, pf)
			}
		}
	}
	return out
}

// procAddr decodes "0100007F:1F40" (IPv4) or 32 hex digits (IPv6), each
// 32-bit word in host byte order (little-endian on the kernels we support).
func procAddr(s string) (netip.Addr, uint64, bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	h := s[:i]
	if len(h) != 8 && len(h) != 32 {
		return netip.Addr{}, 0, false
	}
	b := make([]byte, 0, 16)
	for w := 0; w < len(h); w += 8 {
		v, err := strconv.ParseUint(h[w:w+8], 16, 32)
		if err != nil || v > math.MaxUint32 {
			return netip.Addr{}, 0, false
		}
		// /proc/net/tcp prints each 32-bit word in host order (little endian on amd64 and arm64).
		b = binary.LittleEndian.AppendUint32(b, uint32(v))
	}
	a, _ := netip.AddrFromSlice(b)
	return a.Unmap(), port, true
}

// NFTRuleset is the nft -f input: atomic, replaces only the subject's table.
func NFTRuleset(subject string, in *Ingress, mode string) (string, error) {
	if in == nil {
		return "", errors.New("ingress: no ingress section in the profile")
	}
	t := IngressTable(subject)
	v4, v6 := allowed(in)
	var ports []string
	for _, p := range in.Ports {
		ports = append(ports, strconv.Itoa(int(p)))
	}
	dport := "tcp dport { " + strings.Join(ports, ", ") + " }"
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n", t, t, t)
	b.WriteString("  chain input {\n    type filter hook input priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    iif \"lo\" %s accept\n", dport)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "    ip saddr { %s } %s accept\n", strings.Join(v4, ", "), dport)
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "    ip6 saddr { %s } %s accept\n", strings.Join(v6, ", "), dport)
	}
	switch mode {
	case ModeObserve:
		fmt.Fprintf(&b, "    %s ct state new log prefix %q counter\n", dport, LogPrefix(subject))
	case ModeBlock:
		fmt.Fprintf(&b, "    %s log prefix %q limit rate 10/second counter drop\n", dport, LogPrefix(subject))
		fmt.Fprintf(&b, "    %s counter drop\n", dport)
	default:
		return "", errors.New("mode must be observe or block")
	}
	b.WriteString("  }\n}\n")
	return b.String(), nil
}

// NFTRemove deletes only the subject's table.
func NFTRemove(nft, subject string) [][]string {
	return [][]string{{nft, "delete", "table", "inet", IngressTable(subject)}}
}

// IPTablesCmds is the fallback where nft is absent (CentOS 6, 7): one chain
// per port jumped from the first position of INPUT, RETURN for loopback and
// the allowed sources, then LOG (observe) or DROP (block). IPv6 only when
// ip6tables is given.
func IPTablesCmds(ipt, ip6t, subject string, in *Ingress, mode string) ([][]string, error) {
	if in == nil {
		return nil, errors.New("ingress: no ingress section in the profile")
	}
	if mode != ModeObserve && mode != ModeBlock {
		return nil, errors.New("mode must be observe or block")
	}
	v4, v6 := allowed(in)
	var out [][]string
	fams := []struct {
		bin  string
		srcs []string
	}{{ipt, v4}}
	if ip6t != "" {
		fams = append(fams, struct {
			bin  string
			srcs []string
		}{ip6t, v6})
	}
	for _, f := range fams {
		for _, port := range in.Ports {
			c, p := IngressChain(subject, port), strconv.Itoa(int(port))
			out = append(out, []string{f.bin, "-N", c}, []string{f.bin, "-A", c, "-i", "lo", "-j", "RETURN"})
			for _, s := range f.srcs {
				out = append(out, []string{f.bin, "-A", c, "-s", s, "-j", "RETURN"})
			}
			out = append(out, []string{f.bin, "-A", c, "-m", "limit", "--limit", "10/second", "-j", "LOG", "--log-prefix", LogPrefix(subject)})
			if mode == ModeBlock {
				out = append(out, []string{f.bin, "-A", c, "-j", "DROP"})
			}
			out = append(out, []string{f.bin, "-I", "INPUT", "1", "-p", "tcp", "--dport", p, "-j", c})
		}
	}
	return out, nil
}

// IPTablesRemove undoes IPTablesCmds; errors for a chain that is not there
// are expected and ignored by the caller.
func IPTablesRemove(ipt, ip6t, subject string, ports []uint16) [][]string {
	var out [][]string
	for _, bin := range []string{ipt, ip6t} {
		if bin == "" {
			continue
		}
		for _, port := range ports {
			c := IngressChain(subject, port)
			out = append(out, []string{bin, "-D", "INPUT", "-p", "tcp", "--dport", strconv.Itoa(int(port)), "-j", c},
				[]string{bin, "-F", c}, []string{bin, "-X", c})
		}
	}
	return out
}

// WouldRefuse says whether a peer connecting to the application would be
// refused by the lock.
func WouldRefuse(in *Ingress, peer netip.Addr) bool {
	if in == nil || peer.IsLoopback() {
		return false
	}
	peer = peer.Unmap()
	for _, list := range [][]string{in.Edge, in.Admin} {
		for _, s := range list {
			if p, err := ParsePrefix(s); err == nil && p.Contains(peer) {
				return false
			}
		}
	}
	return true
}
