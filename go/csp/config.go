// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package csp is the browser-side protection of the edge (S-0054, spec/suite/csp.md): it adds a Content Security
// Policy to the pages of legacy web applications, collects the browsers' violation reports, inventories what the
// pages load, proposes a candidate policy for the operator to approve, and checks the scripts the legacy server
// serves against the approved list. It never rewrites a page (S-0035: no script, no attribute is added to HTML).
package csp

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// DefaultReportPath is where browsers send violation reports (BK-CP20). The edge answers it; it never reaches the
// legacy application.
const DefaultReportPath = "/__possessio/csp-report"

// MaxPolicyBytes is the longest policy value accepted (BK-CP03).
const MaxPolicyBytes = 4096

// DefaultMaxScriptBytes is the largest script the edge checks in full (BK-CP31).
const DefaultMaxScriptBytes = 2 << 20

// ScriptMode is the mode of script integrity on a route (BK-CP30).
type ScriptMode string

const (
	ScriptOff     ScriptMode = "off"
	ScriptMonitor ScriptMode = "monitor"
	ScriptEnforce ScriptMode = "enforce"
)

// Route is the browser-side protection of one path prefix of one application.
type Route struct {
	Prefix string `json:"prefix"`
	// Enforce is the policy the browser applies (Content-Security-Policy). Empty: none.
	Enforce string `json:"enforce,omitempty"`
	// ReportOnly is the policy the browser only reports (Content-Security-Policy-Report-Only). Empty: none.
	ReportOnly string `json:"reportOnly,omitempty"`
	// Learn turns on the read-only inventory of the HTML pages of the route (BK-CP40).
	Learn bool `json:"learn,omitempty"`
	// UnsafeAccepted is the owner and reason for an enforced policy that keeps 'unsafe-inline', 'unsafe-eval',
	// 'unsafe-hashes' or a wildcard script source (BK-CP04). Empty: such a policy is refused at load.
	UnsafeAccepted string `json:"unsafeAccepted,omitempty"`
	// Scripts is script integrity on the route (BK-CP30..CP37).
	Scripts Scripts `json:"scripts"`
	// Promote is how the route leaves report-only (BK-CP80): "auto" (default) promotes it to enforce by itself
	// after a clean learning window, or at once when the deployment goes under attack; "manual" waits for an
	// operator's approve.
	Promote string `json:"promote,omitempty"`
}

// Auto holds the thresholds of automatic promotion (BK-CP81..CP83). Zero values take the defaults.
type Auto struct {
	// MinDays is the shortest learning window: two weekly cycles by default, so weekly pages and jobs are seen.
	MinDays int `json:"minDays,omitempty"`
	// QuietDays is how long the candidate must stay unchanged (no new source, no new script digest).
	QuietDays int `json:"quietDays,omitempty"`
	// MinClients is how many distinct client addresses must have loaded pages of the route.
	MinClients int `json:"minClients,omitempty"`
	// AttackLookbackMinutes: under attack, what was first seen this long before the attack began, or later, is
	// left out of the promoted policy (an attack is detected some time after it starts).
	// Absent: DefaultAttackLookback; 0 is allowed (everything seen before the attack counts).
	AttackLookbackMinutes *int `json:"attackLookbackMinutes,omitempty"`
}

// Lookback is AttackLookbackMinutes as a duration.
func (a Auto) Lookback() time.Duration {
	if a.AttackLookbackMinutes == nil {
		return DefaultAttackLookback * time.Minute
	}
	return time.Duration(*a.AttackLookbackMinutes) * time.Minute
}

// Defaults of Auto (BK-CP81).
const (
	DefaultMinDays        = 14
	DefaultQuietDays      = 7
	DefaultMinClients     = 50
	DefaultAttackLookback = 60
)

// Scripts holds the approved digests of the scripts served under a route.
type Scripts struct {
	Mode ScriptMode `json:"mode"`
	// Approved maps a script path (no query) to the SHA-256 digests, base64, of its decoded content. More than one
	// digest per path is allowed while a new version rolls out.
	Approved map[string][]string `json:"approved,omitempty"`
	// Unlisted is what happens in enforce to a script whose path is not in Approved: "refuse" (default) or "allow".
	Unlisted string `json:"unlisted,omitempty"`
}

// App is one protected web application, matched by host.
type App struct {
	ID     string   `json:"id"`
	Hosts  []string `json:"hosts"`
	Routes []Route  `json:"routes"`
}

// Policy is one version of the browser-side protection of the deployment (BK-CP50).
type Policy struct {
	Version        int    `json:"version"`
	ReportPath     string `json:"reportPath,omitempty"`
	MaxScriptBytes int    `json:"maxScriptBytes,omitempty"`
	// LearnClients is how many distinct client addresses must have received an item before the inventory records
	// it (BK-CP46). Default 2.
	LearnClients int   `json:"learnClients,omitempty"`
	Apps         []App `json:"apps"`
	// Auto are the thresholds of automatic promotion (BK-CP81).
	Auto Auto `json:"auto"`
	// DeniedScripts are SHA-256 digests (base64) of scripts the subscribers' central classified as compromised
	// (BK-CP92). A script with one of them is refused on routes that check scripts, in monitor as in enforce.
	DeniedScripts []string `json:"deniedScripts,omitempty"`

	hosts  map[string]*App
	denied map[string]bool
}

// Denied reports whether the digest is on the central's list (BK-CP92).
func (p *Policy) Denied(digest string) bool { return digest != "" && p.denied[digest] }

// ErrPolicy is returned for a policy file that cannot be applied.
var ErrPolicy = errors.New("csp: policy refused")

var (
	idRE       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	hostRE     = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]{1,5})?$`)
	digestRE   = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	directives = map[string]bool{
		"default-src": true, "script-src": true, "script-src-elem": true, "script-src-attr": true, "style-src": true,
		"style-src-elem": true, "style-src-attr": true, "img-src": true, "font-src": true, "connect-src": true,
		"media-src": true, "object-src": true, "frame-src": true, "child-src": true, "worker-src": true,
		"manifest-src": true, "base-uri": true, "form-action": true, "frame-ancestors": true,
		"upgrade-insecure-requests": true, "block-all-mixed-content": true, "sandbox": true,
		"require-trusted-types-for": true, "trusted-types": true, "report-uri": true, "report-to": true,
	}
)

// ParsePolicy reads and validates a policy file. Duplicate keys, unknown directives, header-breaking characters and
// unsafe script sources without an accepted reason are refused (BK-CP02..CP05).
func ParsePolicy(raw []byte) (*Policy, error) {
	if _, err := jsonstrict.ParseObject(string(raw)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	var p Policy
	if err := decodeStrict(raw, &p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if p.Version < 1 {
		return errors.New("version must be 1 or more")
	}
	if p.ReportPath == "" {
		p.ReportPath = DefaultReportPath
	}
	if !strings.HasPrefix(p.ReportPath, "/__possessio/") || strings.ContainsAny(p.ReportPath, "?#; \t\r\n\"'") {
		return fmt.Errorf("reportPath %q must be a plain path under /__possessio/", p.ReportPath)
	}
	if p.MaxScriptBytes == 0 {
		p.MaxScriptBytes = DefaultMaxScriptBytes
	}
	if p.MaxScriptBytes < 1024 || p.MaxScriptBytes > 16<<20 {
		return errors.New("maxScriptBytes must be between 1 KiB and 16 MiB")
	}
	if p.LearnClients == 0 {
		p.LearnClients = 2
	}
	if p.LearnClients < 1 || p.LearnClients > 100 {
		return errors.New("learnClients must be between 1 and 100")
	}
	if err := p.Auto.validate(); err != nil {
		return err
	}
	p.denied = map[string]bool{}
	for _, d := range p.DeniedScripts {
		if !digestRE.MatchString(d) || p.denied[d] {
			return fmt.Errorf("deniedScripts: %q is not SHA-256 base64 or is repeated", d)
		}
		p.denied[d] = true
	}
	p.hosts = map[string]*App{}
	ids := map[string]bool{}
	for i := range p.Apps {
		a := &p.Apps[i]
		if !idRE.MatchString(a.ID) || ids[a.ID] {
			return fmt.Errorf("app id %q invalid or repeated", a.ID)
		}
		ids[a.ID] = true
		if len(a.Hosts) == 0 {
			return fmt.Errorf("app %s: no hosts", a.ID)
		}
		for _, h := range a.Hosts {
			h = strings.ToLower(h)
			if !hostRE.MatchString(h) || p.hosts[h] != nil {
				return fmt.Errorf("app %s: host %q invalid or used by another app", a.ID, h)
			}
			p.hosts[h] = a
		}
		prefixes := map[string]bool{}
		for j := range a.Routes {
			r := &a.Routes[j]
			if !strings.HasPrefix(r.Prefix, "/") || prefixes[r.Prefix] || strings.ContainsAny(r.Prefix, "?#") {
				return fmt.Errorf("app %s: route prefix %q invalid or repeated", a.ID, r.Prefix)
			}
			prefixes[r.Prefix] = true
			if err := r.validate(p.ReportPath); err != nil {
				return fmt.Errorf("app %s route %s: %v", a.ID, r.Prefix, err)
			}
		}
		// longest prefix first
		sort.SliceStable(a.Routes, func(x, y int) bool { return len(a.Routes[x].Prefix) > len(a.Routes[y].Prefix) })
	}
	return nil
}

func (r *Route) validate(reportPath string) error {
	for _, v := range []struct{ name, val string }{{"enforce", r.Enforce}, {"reportOnly", r.ReportOnly}} {
		if v.val == "" {
			continue
		}
		d, err := ParseDirectives(v.val)
		if err != nil {
			return fmt.Errorf("%s: %v", v.name, err)
		}
		if v.name == "enforce" && r.UnsafeAccepted == "" {
			if u := unsafeSources(d); len(u) > 0 {
				return fmt.Errorf("enforce keeps %s: set unsafeAccepted with owner and reason, or remove it (BK-CP04)", strings.Join(u, ", "))
			}
		}
	}
	switch r.Promote {
	case "":
		r.Promote = "auto"
	case "auto", "manual":
	default:
		return fmt.Errorf("promote %q: auto or manual", r.Promote)
	}
	switch r.Scripts.Mode {
	case "":
		r.Scripts.Mode = ScriptOff
	case ScriptOff, ScriptMonitor, ScriptEnforce:
	default:
		return fmt.Errorf("scripts.mode %q", r.Scripts.Mode)
	}
	switch r.Scripts.Unlisted {
	case "":
		r.Scripts.Unlisted = "refuse"
	case "refuse", "allow":
	default:
		return fmt.Errorf("scripts.unlisted %q", r.Scripts.Unlisted)
	}
	for path, ds := range r.Scripts.Approved {
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") {
			return fmt.Errorf("approved script path %q", path)
		}
		if len(ds) == 0 {
			return fmt.Errorf("approved script %s has no digest", path)
		}
		for _, d := range ds {
			if !digestRE.MatchString(d) {
				return fmt.Errorf("approved script %s: digest %q is not SHA-256 base64", path, d)
			}
		}
	}
	return nil
}

func (a *Auto) validate() error {
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	def(&a.MinDays, DefaultMinDays)
	def(&a.QuietDays, DefaultQuietDays)
	def(&a.MinClients, DefaultMinClients)
	switch {
	case a.MinDays < 7 || a.MinDays > 90:
		return errors.New("auto.minDays must be between 7 (one weekly cycle) and 90")
	case a.QuietDays < 1 || a.QuietDays > a.MinDays:
		return errors.New("auto.quietDays must be between 1 and minDays")
	case a.MinClients < 10 || a.MinClients > 100000:
		return errors.New("auto.minClients must be between 10 and 100000")
	case a.AttackLookbackMinutes != nil && (*a.AttackLookbackMinutes < 0 || *a.AttackLookbackMinutes > 1440):
		return errors.New("auto.attackLookbackMinutes must be between 0 and 1440")
	}
	return nil
}

// Directive is one parsed directive: lower-case name and its sources as written.
type Directive struct {
	Name    string
	Sources []string
}

// ParseDirectives splits a policy into directives and refuses what could break the header or the policy: control
// characters, non-ASCII, quotes outside keywords, commas (a comma starts a second policy), unknown or repeated
// directive names (BK-CP03).
func ParseDirectives(policy string) ([]Directive, error) {
	if len(policy) > MaxPolicyBytes {
		return nil, fmt.Errorf("policy longer than %d bytes", MaxPolicyBytes)
	}
	for _, c := range policy {
		if c < 0x20 || c > 0x7e || c == ',' {
			return nil, fmt.Errorf("character %q not allowed in a policy", c)
		}
	}
	var out []Directive
	seen := map[string]bool{}
	for _, part := range strings.Split(policy, ";") {
		f := strings.Fields(part)
		if len(f) == 0 {
			continue
		}
		name := strings.ToLower(f[0])
		if !directives[name] {
			return nil, fmt.Errorf("unknown directive %q", f[0])
		}
		if seen[name] {
			return nil, fmt.Errorf("directive %q repeated", name)
		}
		seen[name] = true
		for _, s := range f[1:] {
			if strings.Contains(s, "'") && !(strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") && strings.Count(s, "'") == 2) {
				return nil, fmt.Errorf("source %q has a stray quote", s)
			}
		}
		out = append(out, Directive{Name: name, Sources: f[1:]})
	}
	if len(out) == 0 {
		return nil, errors.New("empty policy")
	}
	return out, nil
}

// unsafeSources lists the sources that defeat the purpose of the policy for scripts (BK-CP04).
func unsafeSources(ds []Directive) []string {
	var out []string
	scriptish := map[string]bool{"default-src": true, "script-src": true, "script-src-elem": true, "script-src-attr": true}
	hasScriptSrc := false
	for _, d := range ds {
		if d.Name == "script-src" {
			hasScriptSrc = true
		}
	}
	for _, d := range ds {
		if !scriptish[d.Name] || (d.Name == "default-src" && hasScriptSrc) {
			continue
		}
		for _, s := range d.Sources {
			ls := strings.ToLower(s)
			switch {
			case ls == "'unsafe-inline'", ls == "'unsafe-eval'", ls == "'unsafe-hashes'", ls == "*",
				ls == "http:", ls == "https:", ls == "data:", ls == "blob:":
				out = append(out, d.Name+" "+s)
			}
		}
	}
	return out
}

// Lookup returns the application and route for a host and path, or nil when the edge adds nothing.
func (p *Policy) Lookup(host, path string) (*App, *Route) {
	if p == nil {
		return nil, nil
	}
	a := p.hosts[strings.ToLower(host)]
	if a == nil {
		return nil, nil
	}
	for i := range a.Routes {
		if strings.HasPrefix(path, a.Routes[i].Prefix) {
			return a, &a.Routes[i]
		}
	}
	return a, nil
}
