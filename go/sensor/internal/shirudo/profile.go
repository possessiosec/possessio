// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package shirudo turns the profile learned on a legacy web server into kernel
// containment (shirudo-legacy.md, BK-SL01..BK-SL40): Tetragon policies for
// what an exploited web worker does next (exec, writes to the web root, SCTP
// and AF_ALG sockets, kernel modules, outbound connections) and a netfilter
// table that lets only the Possessio edge reach the application port. Every
// part runs first in observation, recording what it would refuse; refusal
// comes only after the promotion rules (BK-SL20..BK-SL24) or an early,
// recorded decision on the server. Hosts without eBPF keep the sensor and the
// fence; the probe says so (BK-SL03).
package shirudo

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"possessio/sensor/internal/strictjson"
)

// Format names the profile file (BK-SL05).
const Format = "possessio-shirudo-legacy/1"

// Modes of a policy set (BK-SL10).
const (
	ModeObserve = "observe" // record what would be refused; never changes what the application may do
	ModeBlock   = "block"   // refuse
)

// Limits keep the generated policies small and the input bounded (BK-SL06).
const (
	MaxWorkers  = 8
	MaxExec     = 64
	MaxWebRoots = 8
	MaxPrefixes = 64
	MaxPorts    = 8
	MaxFlagged  = 256
	maxPath     = 255
)

// Classes of web worker the base policy covers (BK-SL02), by executable base
// name; versioned names (php-fpm8.2, python3.11) match their family.
var classes = map[string][]string{
	"nginx":   {"nginx", "openresty"},
	"httpd":   {"httpd", "apache2", "lighttpd"},
	"php-fpm": {"php-fpm", "php-cgi", "php"},
	"node":    {"node", "nodejs"},
	"ruby":    {"ruby", "puma", "unicorn"},
	"python":  {"python", "python3", "gunicorn", "uwsgi"},
}

// Classes lists the worker classes, sorted.
func Classes() []string {
	out := make([]string, 0, len(classes))
	for c := range classes {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Ingress is the network entry the profile locks (BK-SL30): only the edge,
// loopback and the administrative sources reach the application ports.
type Ingress struct {
	Ports []uint16 `json:"ports"`
	Edge  []string `json:"edge"`
	Admin []string `json:"admin,omitempty"`
	Seen  []string `json:"seen,omitempty"` // sources seen during observation, for the no-lockout check (BK-SL33)
}

// Routine is a declared rare job (month close, backup, certificate renewal).
type Routine struct {
	Name string `json:"name"`
	Seen bool   `json:"seen"`
}

// Flagged is something seen that a person must decide before it enters the
// profile (BK-SL07): a shell, an interpreter or a download tool started by
// the worker, a public destination, an unexpected source.
type Flagged struct {
	Kind  string `json:"kind"` // exec | egress | ingress
	Item  string `json:"item"`
	Why   string `json:"why"`
	Count int    `json:"count"`
}

// Profile is what the policies are generated from. It holds only what the
// application was seen doing (BK-SL05); anything absent is refused in block.
type Profile struct {
	Format   string    `json:"format"`
	Subject  string    `json:"subject"`
	Class    string    `json:"class"`
	Workers  []string  `json:"workers"`
	Exec     []string  `json:"exec"`
	WebRoots []string  `json:"web_roots"`
	Egress   []string  `json:"egress"`
	Ingress  *Ingress  `json:"ingress,omitempty"`
	Routines []Routine `json:"routines,omitempty"`
	Flagged  []Flagged `json:"flagged,omitempty"`
	LastNew  string    `json:"last_new,omitempty"` // RFC 3339: last time an item entered the profile
}

var (
	subjectRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`) // a TracingPolicy name is a DNS-1123 label
	pathRe    = regexp.MustCompile(`^/[A-Za-z0-9._/+@-]*$`)
)

func inFamily(base string, fam []string) bool {
	for _, f := range fam {
		if base == f {
			return true
		}
		if strings.HasPrefix(base, f) && strings.Trim(base[len(f):], "0123456789.") == "" {
			return true
		}
	}
	return false
}

// CheckPath refuses a path that would change the policy's meaning or a
// path the kernel would never report: relative, unclean, too long, or with
// quotes, spaces, globs or control characters.
func CheckPath(p string) error {
	if len(p) == 0 || len(p) > maxPath || !pathRe.MatchString(p) || path.Clean(p) != p {
		return fmt.Errorf("path %q: must be absolute, clean, at most %d bytes of [A-Za-z0-9._/+@-]", p, maxPath)
	}
	return nil
}

// ParsePrefix accepts an address or a CIDR and returns it canonical.
func ParsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("prefix %q: %v", s, err)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("address %q: %v", s, err)
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

// forbiddenPorts are never locked: remote administration must survive a
// mistake (as the fence, BK-N114).
var forbiddenPorts = map[uint16]bool{22: true, 3389: true, 5985: true, 5986: true}

// Validate checks the profile before anything is generated from it.
func (p *Profile) Validate() error {
	if p.Format != Format {
		return fmt.Errorf("profile: format must be %s", Format)
	}
	if !subjectRe.MatchString(p.Subject) {
		return errors.New("profile: subject must match ^[a-z0-9][a-z0-9-]{0,31}$")
	}
	fam, ok := classes[p.Class]
	if !ok {
		return fmt.Errorf("profile: class must be one of %s", strings.Join(Classes(), ", "))
	}
	if len(p.Workers) == 0 || len(p.Workers) > MaxWorkers {
		return fmt.Errorf("profile: between 1 and %d workers", MaxWorkers)
	}
	for _, w := range p.Workers {
		if err := CheckPath(w); err != nil {
			return fmt.Errorf("profile: worker: %v", err)
		}
		if !inFamily(path.Base(w), fam) {
			return fmt.Errorf("profile: worker %s is not of class %s", w, p.Class)
		}
	}
	if len(p.Exec) > MaxExec {
		return fmt.Errorf("profile: at most %d programs", MaxExec)
	}
	for _, x := range p.Exec {
		if err := CheckPath(x); err != nil {
			return fmt.Errorf("profile: exec: %v", err)
		}
	}
	if len(p.WebRoots) > MaxWebRoots {
		return fmt.Errorf("profile: at most %d web roots", MaxWebRoots)
	}
	for _, w := range p.WebRoots {
		if err := CheckPath(w); err != nil || w == "/" {
			return fmt.Errorf("profile: web root %q: absolute, clean and not /", w)
		}
	}
	if len(p.Egress) > MaxPrefixes {
		return fmt.Errorf("profile: at most %d destinations", MaxPrefixes)
	}
	for _, e := range p.Egress {
		pf, err := ParsePrefix(e)
		if err != nil {
			return fmt.Errorf("profile: egress: %v", err)
		}
		if !pf.Addr().Is4() {
			return fmt.Errorf("profile: egress %s: only IPv4 destinations are filtered by the policy", e)
		}
		if pf.Bits() < 8 {
			return fmt.Errorf("profile: egress %s: prefix shorter than /8 allows too much", e)
		}
	}
	if in := p.Ingress; in != nil {
		if len(in.Ports) == 0 || len(in.Ports) > MaxPorts {
			return fmt.Errorf("profile: ingress: between 1 and %d ports", MaxPorts)
		}
		for _, port := range in.Ports {
			if port == 0 || forbiddenPorts[port] {
				return fmt.Errorf("profile: ingress: port %d is never locked", port)
			}
		}
		if len(in.Edge) == 0 {
			return errors.New("profile: ingress: the edge address is required (the lock never cuts the edge)")
		}
		for _, list := range [][]string{in.Edge, in.Admin, in.Seen} {
			if len(list) > MaxPrefixes {
				return fmt.Errorf("profile: ingress: at most %d sources per list", MaxPrefixes)
			}
			for _, s := range list {
				if _, err := ParsePrefix(s); err != nil {
					return fmt.Errorf("profile: ingress: %v", err)
				}
			}
		}
	}
	if len(p.Flagged) > MaxFlagged {
		return fmt.Errorf("profile: at most %d flagged items", MaxFlagged)
	}
	if p.LastNew != "" {
		if _, err := time.Parse(time.RFC3339, p.LastNew); err != nil {
			return errors.New("profile: last_new must be RFC 3339")
		}
	}
	return nil
}

// Load parses a profile strictly (duplicate keys, unknown members, trailing
// data and invalid UTF-8 refused) and validates it.
func Load(raw []byte) (*Profile, error) {
	var p Profile
	if err := strictjson.Decode(raw, &p); err != nil {
		return nil, fmt.Errorf("profile: %v", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p.normalize()
	return &p, nil
}

// Marshal writes the profile with sorted lists, so the same learning gives
// the same bytes.
func (p *Profile) Marshal() ([]byte, error) {
	p.normalize()
	b, err := strictjson.Marshal(p)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func (p *Profile) normalize() {
	p.Workers = uniq(p.Workers)
	p.Exec = uniq(p.Exec)
	p.WebRoots = uniq(p.WebRoots)
	p.Egress = canonPrefixes(p.Egress)
	if p.Ingress != nil {
		ps := append([]uint16(nil), p.Ingress.Ports...)
		sort.Slice(ps, func(i, j int) bool { return ps[i] < ps[j] })
		var dp []uint16
		for i, x := range ps {
			if i == 0 || x != ps[i-1] {
				dp = append(dp, x)
			}
		}
		p.Ingress.Ports = dp
		p.Ingress.Edge = canonPrefixes(p.Ingress.Edge)
		p.Ingress.Admin = canonPrefixes(p.Ingress.Admin)
		p.Ingress.Seen = canonPrefixes(p.Ingress.Seen)
	}
	sort.Slice(p.Routines, func(i, j int) bool { return p.Routines[i].Name < p.Routines[j].Name })
	sort.Slice(p.Flagged, func(i, j int) bool {
		a, b := p.Flagged[i], p.Flagged[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Item < b.Item
	})
}

func uniq(xs []string) []string {
	if len(xs) == 0 {
		return xs
	}
	s := append([]string(nil), xs...)
	sort.Strings(s)
	out := s[:1]
	for _, x := range s[1:] {
		if x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	return out
}

func canonPrefixes(xs []string) []string {
	var out []string
	for _, x := range xs {
		if p, err := ParsePrefix(x); err == nil {
			out = append(out, p.String())
		} else {
			out = append(out, x) // Validate already refused it; kept so the error stays visible
		}
	}
	return uniq(out)
}
