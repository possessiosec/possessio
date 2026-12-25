// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Exit codes of the watch (BK-EX63). The highest applicable one wins in the order Overdue, Pending, Triage.
const (
	ExitOK      = 0  // nothing pending for the pinned versions
	ExitError   = 1  // a source or file could not be read; never read as "nothing pending"
	ExitUsage   = 2  // bad flags
	ExitPending = 10 // an advisory affects a pinned version and its deadline has not passed
	ExitOverdue = 11 // an advisory affects a pinned version past its deadline: alarm
	ExitTriage  = 12 // a signal needs a human: data the watch cannot decide on, or a fix only in other lines
)

// Kind of a finding.
type Kind string

const (
	KindAdvisory        Kind = "advisory"         // a GHSA advisory affects the pin
	KindSecurityRelease Kind = "security-release" // a newer release of the pinned line carries security fixes
	KindUnknown         Kind = "unknown"          // an advisory the watch cannot decide on
	KindOtherLines      Kind = "other-lines"      // security releases only in other lines after the line's last release
	KindUnsupported     Kind = "unsupported-line" // the pinned line is no longer among the supported lines
	KindDrift           Kind = "drift"            // a pin file references an Envoy that is not in the lockfile
)

// Finding is one thing the watch reports for a pinned version.
type Finding struct {
	Kind     Kind
	Version  Version // the pinned version it is about
	ID       string  // GHSA id or release tag
	CVE      string
	Severity string // critical, high, medium, low, unknown
	Summary  string
	URL      string
	FixedIn  *Version  // minimum fixed version in the same line, nil when the line has none
	Clock    time.Time // start of the deadline clock (publication)
	Deadline time.Time // zero when the tier has no deadline
	Overdue  bool
	Releases []string // for other-lines: the releases with security fixes
}

// Report is the result of one assessment.
type Report struct {
	Versions []Version // distinct pinned versions, ascending
	Findings []Finding
	Target   *Version // smallest version that clears every advisory and security release found, nil if none
	Silenced int      // undecided advisories left out because they are in the triage file
}

// Options of Assess.
type Options struct {
	Now            time.Time
	SupportedLines int // how many of the newest lines count as supported; 0 means 4
	// Triaged are advisories a human already decided the watch cannot judge (BK-EX66), id → reason. They only
	// silence an undecided advisory; an advisory the data shows affecting the pin is reported regardless.
	Triaged map[string]string
	Project string // name written in the findings; "" means Envoy
}

// Deadlines per severity (BK-EX50 via BK-EX62). Critical uses the 72 h tier: the watch cannot tell whether a flaw
// is exploited or reachable from the edge, so it takes the strictest reading and leaves the downgrade to a human.
// A security release without severity counts as high.
var Deadlines = map[string]time.Duration{
	"critical": 72 * time.Hour,
	"high":     7 * 24 * time.Hour,
	"unknown":  7 * 24 * time.Hour,
	"medium":   30 * 24 * time.Hour,
}

// OtherLinesGrace is how long after the last release of the pinned line a security release of a newer line still
// counts as the same round of fixes.
const OtherLinesGrace = 72 * time.Hour

// state of one advisory against one version.
type state int

const (
	notAffected state = iota
	affected
	undecided
)

// judge decides one advisory for v. Per entry: a fixed version in the same line decides alone (GitHub ranges often
// ignore backports, such as "<1.40.0" with 1.36.12 fixed); without one, a line newer than every fixed version is
// taken as fixed (it was cut after the fix); otherwise the range decides; no fixed version and no readable range is
// undecided.
func judge(a Advisory, v Version) (state, *Version) {
	if len(a.Affected) == 0 {
		return undecided, nil
	}
	result := notAffected
	var fix *Version
	for _, e := range a.Affected {
		s, f := judgeEntry(e, v)
		switch {
		case s == affected:
			if result != affected || (f != nil && (fix == nil || f.Compare(*fix) > 0)) {
				fix = f
			}
			result = affected
		case s == undecided && result == notAffected:
			result = undecided
		}
	}
	return result, fix
}

func judgeEntry(e Affected, v Version) (state, *Version) {
	patched := versionTokens(e.Patched)
	for _, p := range patched { // ascending: the first in the line is the minimum fix
		if p.Line() == v.Line() {
			if v.Compare(p) < 0 {
				pp := p
				return affected, &pp
			}
			return notAffected, nil
		}
	}
	if n := len(patched); n > 0 && patched[n-1].Line().less(v.Line()) {
		return notAffected, nil
	}
	ts, ok := parseRange(e.Range)
	if !ok {
		return undecided, nil
	}
	if rangeHolds(ts, v) {
		return affected, nil
	}
	return notAffected, nil
}

var (
	securityRe = regexp.MustCompile(`(?im)^[\s*-]*(upstream\s+)?security\s+(fix|fixes|update|updates)\b|CVE-\d{4}-\d{4,}`)
	cveFindRe  = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

func securityRelease(r Release) bool { return securityRe.MatchString(r.Body) }

// Assess compares the advisories and releases with the pinned versions.
func Assess(pins []Pin, refs []Ref, advs []Advisory, rels []Release, opt Options) Report {
	if opt.SupportedLines <= 0 {
		opt.SupportedLines = 4
	}
	if opt.Project == "" {
		opt.Project = "Envoy"
	}
	// What was published after the evaluation instant does not exist yet: a replay with -now sees the past as it was.
	var a2 []Advisory
	for _, a := range advs {
		if !a.Published.After(opt.Now) {
			a2 = append(a2, a)
		}
	}
	var r2 []Release
	for _, r := range rels {
		if !r.Published.After(opt.Now) {
			r2 = append(r2, r)
		}
	}
	advs, rels = a2, r2
	var rep Report
	seen := map[Version]bool{}
	for _, p := range pins {
		seen[p.Version] = true
	}
	for _, r := range refs {
		seen[r.Version] = true
	}
	for v := range seen {
		rep.Versions = append(rep.Versions, v)
	}
	sortVersions(rep.Versions)

	for _, d := range Drift(pins, refs) {
		rep.Findings = append(rep.Findings, Finding{Kind: KindDrift, Version: d.Version, ID: d.File,
			Summary: "a referência " + EnvoyImage + ":" + d.Tag + " não é uma linha de " + LockFile})
	}

	var pending []Advisory
	for _, v := range rep.Versions {
		for _, a := range advs {
			if a.Withdrawn {
				continue
			}
			s, fix := judge(a, v)
			switch s {
			case affected:
				rep.Findings = append(rep.Findings, advisoryFinding(a, v, fix, opt.Now))
				pending = append(pending, a)
			case undecided:
				if _, ok := opt.Triaged[a.ID]; ok {
					rep.Silenced++
					continue
				}
				rep.Findings = append(rep.Findings, Finding{Kind: KindUnknown, Version: v, ID: a.ID, CVE: a.CVE,
					Severity: sev(a.Severity), Summary: a.Summary, URL: a.URL, Clock: a.Published})
			}
		}
		rep.Findings = append(rep.Findings, releaseFindings(v, rels, opt)...)
	}
	rep.Target = target(rep, pending)
	return rep
}

func sev(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func advisoryFinding(a Advisory, v Version, fix *Version, now time.Time) Finding {
	f := Finding{Kind: KindAdvisory, Version: v, ID: a.ID, CVE: a.CVE, Severity: sev(a.Severity), Summary: a.Summary,
		URL: a.URL, FixedIn: fix, Clock: a.Published}
	setDeadline(&f, now)
	return f
}

func setDeadline(f *Finding, now time.Time) {
	if d, ok := Deadlines[f.Severity]; ok {
		f.Deadline = f.Clock.Add(d)
		f.Overdue = now.After(f.Deadline)
	}
}

func releaseFindings(v Version, rels []Release, opt Options) []Finding {
	var out []Finding
	lines := map[Line]bool{}
	var lastInLine time.Time
	var newer []Release
	for _, r := range rels {
		if r.Prerelease {
			continue
		}
		lines[r.Version.Line()] = true
		if r.Version.Line() == v.Line() {
			if r.Published.After(lastInLine) {
				lastInLine = r.Published
			}
			if r.Version.Compare(v) > 0 && securityRelease(r) {
				newer = append(newer, r)
			}
		}
	}
	sort.Slice(newer, func(i, j int) bool { return newer[i].Version.Compare(newer[j].Version) < 0 })
	if len(newer) > 0 {
		r := newer[0]
		fix := r.Version
		f := Finding{Kind: KindSecurityRelease, Version: v, ID: r.Tag, Severity: "unknown", FixedIn: &fix,
			CVE: strings.Join(uniq(cveFindRe.FindAllString(r.Body, 16)), " "), Clock: r.Published,
			Summary: "a release " + r.Tag + " da linha fixada traz correções de segurança"}
		setDeadline(&f, opt.Now)
		out = append(out, f)
	}

	var all []Line
	for l := range lines {
		all = append(all, l)
	}
	sort.Slice(all, func(i, j int) bool { return all[j].less(all[i]) }) // newest first
	supported := false
	for i, l := range all {
		if i < opt.SupportedLines && l == v.Line() {
			supported = true
		}
	}
	if len(all) > 0 && !supported {
		out = append(out, Finding{Kind: KindUnsupported, Version: v, ID: v.Line().String(), Severity: "unknown",
			Summary: "a linha " + v.Line().String() + " não está entre as " + strconv.Itoa(opt.SupportedLines) +
				" linha(s) mais nova(s) de " + opt.Project + "; as correções deixam de chegar a ela"})
	}

	// Security releases in newer lines published well after the last release of the pinned line (Envoy cuts every
	// line on the same day, so a grace keeps a shared fix from counting): a fix that may never come to this line.
	if !lastInLine.IsZero() {
		var others []string
		cves := map[string]bool{}
		for _, r := range rels {
			if r.Prerelease || !v.Line().less(r.Version.Line()) || !r.Published.After(lastInLine.Add(OtherLinesGrace)) ||
				!securityRelease(r) {
				continue
			}
			others = append(others, r.Tag)
			for _, c := range cveFindRe.FindAllString(r.Body, 16) {
				cves[c] = true
			}
		}
		if len(others) > 0 {
			sort.Strings(others)
			var cs []string
			for c := range cves {
				cs = append(cs, c)
			}
			sort.Strings(cs)
			out = append(out, Finding{Kind: KindOtherLines, Version: v, ID: v.Line().String(), Severity: "unknown",
				CVE: strings.Join(cs, " "), Releases: others,
				Summary: "releases de segurança em linhas mais novas depois da última release da " + v.Line().String()})
		}
	}
	return out
}

// target is the smallest version above every pinned version that clears every pending advisory and security
// release, taken from the fixed versions they name; nil when there is nothing to clear or no common fix.
func target(rep Report, pending []Advisory) *Version {
	var cands []Version
	need := false
	for _, f := range rep.Findings {
		if f.Kind == KindAdvisory || f.Kind == KindSecurityRelease {
			need = true
			if f.FixedIn != nil {
				cands = append(cands, *f.FixedIn)
			}
		}
	}
	if !need {
		return nil
	}
	for _, a := range pending {
		for _, e := range a.Affected {
			cands = append(cands, versionTokens(e.Patched)...)
		}
	}
	sortVersions(cands)
	low := rep.Versions[len(rep.Versions)-1]
	for _, c := range cands {
		if c.Compare(low) <= 0 {
			continue
		}
		ok := true
		for _, a := range pending {
			if s, _ := judge(a, c); s != notAffected {
				ok = false
				break
			}
		}
		for _, f := range rep.Findings {
			if f.Kind == KindSecurityRelease && f.FixedIn != nil && c.Line() == f.FixedIn.Line() && c.Compare(*f.FixedIn) < 0 {
				ok = false
			}
		}
		if ok {
			cc := c
			return &cc
		}
	}
	return nil
}

// Exit returns the exit code for the report.
func (r Report) Exit() int {
	code := ExitOK
	for _, f := range r.Findings {
		switch {
		case (f.Kind == KindAdvisory || f.Kind == KindSecurityRelease) && f.Overdue:
			return ExitOverdue
		case f.Kind == KindAdvisory || f.Kind == KindSecurityRelease:
			code = ExitPending
		case code == ExitOK:
			code = ExitTriage
		}
	}
	return code
}

func uniq(s []string) []string {
	m := map[string]bool{}
	var out []string
	for _, x := range s {
		if !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	return out
}
