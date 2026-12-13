// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package bypass finds clients that reach the application without the
// gate: established connections to an application port and access log
// lines whose peer is neither the gate, a monitor, nor (unless allowed)
// loopback (BK-N100..N105). It only reports; it never blocks.
package bypass

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessio/sensor/internal/netconn"
)

// Sources of a finding.
const (
	SourceConnection = "connection"
	SourceAccessLog  = "access_log"
)

// MaxFindings bounds the findings held between two Take calls; the rest
// are counted in Dropped.
const MaxFindings = 10000

// Policy says which ports are the application and who may reach them.
type Policy struct {
	ports         map[uint16]bool
	allowed       []netip.Prefix
	allowLoopback bool
}

// NewPolicy parses the gate and monitor networks. Plain addresses are
// single-host networks.
func NewPolicy(ports []uint16, gate, monitors []string, allowLoopback bool) (Policy, error) {
	p := Policy{ports: map[uint16]bool{}, allowLoopback: allowLoopback}
	for _, pt := range ports {
		if pt == 0 {
			return Policy{}, errors.New("bypass: port 0")
		}
		p.ports[pt] = true
	}
	if len(p.ports) == 0 {
		return Policy{}, errors.New("bypass: no application ports")
	}
	for _, s := range append(append([]string{}, gate...), monitors...) {
		pr, err := ParsePrefix(s)
		if err != nil {
			return Policy{}, err
		}
		p.allowed = append(p.allowed, pr)
	}
	return p, nil
}

// ParsePrefix reads "10.0.0.0/8", "2001:db8::/64" or a plain address,
// unmapping IPv4-mapped IPv6.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("bypass: bad address %q", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	pr, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("bypass: bad network %q", s)
	}
	return pr.Masked(), nil
}

// Allowed reports whether a may reach the application.
func (p Policy) Allowed(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() && p.allowLoopback {
		return true
	}
	for _, pr := range p.allowed {
		if pr.Contains(a) {
			return true
		}
	}
	return false
}

// Finding is one remote seen on an application port without the gate.
// Port is 0 when the access log does not say.
type Finding struct {
	Remote string    `json:"remote"`
	Port   uint16    `json:"port,omitempty"`
	Source string    `json:"source"`
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	addr   netip.Addr
}

type key struct {
	addr   netip.Addr
	port   uint16
	source string
}

type w3c struct {
	cip, sport int
}

// Detector aggregates findings between Take calls.
type Detector struct {
	pol     Policy
	found   map[key]*Finding
	fields  map[string]w3c
	Dropped int
}

// New returns a detector for the policy.
func New(p Policy) *Detector {
	return &Detector{pol: p, found: map[key]*Finding{}, fields: map[string]w3c{}}
}

func (d *Detector) add(a netip.Addr, port uint16, source string, t time.Time) {
	a = a.Unmap()
	if d.pol.Allowed(a) {
		return
	}
	k := key{a, port, source}
	f := d.found[k]
	if f == nil {
		if len(d.found) >= MaxFindings {
			d.Dropped++
			return
		}
		f = &Finding{Remote: a.String(), Port: port, Source: source, First: t, Last: t, addr: a}
		d.found[k] = f
	}
	f.Count++
	if t.Before(f.First) {
		f.First = t
	}
	if t.After(f.Last) {
		f.Last = t
	}
}

// CheckConns looks at established connections whose local port is an
// application port.
func (d *Detector) CheckConns(cs []netconn.Conn, t time.Time) {
	for _, c := range cs {
		if d.pol.ports[c.Local.Port()] {
			d.add(c.Remote.Addr(), c.Local.Port(), SourceConnection, t)
		}
	}
}

// CheckLogLine reads the peer address of one access log line: the first
// field of common and combined logs, or c-ip of W3C (IIS) logs, whose
// #Fields header is remembered per file.
func (d *Detector) CheckLogLine(file, line string, t time.Time) {
	if strings.HasPrefix(line, "#") {
		if strings.HasPrefix(line, "#Fields:") {
			w := w3c{cip: -1, sport: -1}
			for i, f := range strings.Fields(line[len("#Fields:"):]) {
				switch f {
				case "c-ip":
					w.cip = i
				case "s-port":
					w.sport = i
				}
			}
			d.fields[file] = w
		}
		return
	}
	f := strings.Fields(line)
	if len(f) == 0 {
		return
	}
	idx, port := 0, uint16(0)
	if w, ok := d.fields[file]; ok {
		if w.cip < 0 || w.cip >= len(f) {
			return
		}
		idx = w.cip
		if w.sport >= 0 && w.sport < len(f) {
			n, err := strconv.ParseUint(f[w.sport], 10, 16)
			if err != nil {
				return
			}
			port = uint16(n)
			if !d.pol.ports[port] {
				return
			}
		}
	}
	a, err := netip.ParseAddr(strings.Trim(f[idx], "[]"))
	if err != nil {
		return
	}
	d.add(a, port, SourceAccessLog, t)
}

// Take returns the findings sorted by remote and starts over.
func (d *Detector) Take() []Finding {
	out := make([]Finding, 0, len(d.found))
	for _, f := range d.found {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].addr.Compare(out[j].addr); c != 0 {
			return c < 0
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Source < out[j].Source
	})
	d.found = map[key]*Finding{}
	return out
}

// Pages splits findings into pages of at most n (BK-N103).
func Pages(fs []Finding, n int) [][]Finding {
	if n <= 0 {
		n = 100
	}
	var out [][]Finding
	for len(fs) > 0 {
		k := n
		if len(fs) < k {
			k = len(fs)
		}
		out = append(out, fs[:k])
		fs = fs[k:]
	}
	return out
}
