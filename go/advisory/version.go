// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package advisory watches the public security advisories and release notes of the Envoy project and compares them
// with the Envoy versions pinned in the repository (BK-EX61..EX66, spec/suite/envoy-advisory-watch.md). It reads,
// decides and writes a patch for a reviewer; it never applies a change by itself.
package advisory

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Version is an Envoy release number MAJOR.MINOR.PATCH.
type Version struct{ Major, Minor, Patch int }

// Line is the release line MAJOR.MINOR; Envoy backports fixes per line.
type Line struct{ Major, Minor int }

var versionRe = regexp.MustCompile(`^(?:distroless-)?v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$`)

// ParseVersion reads "1.36.13", "v1.36.13" or the image tag "distroless-v1.36.13".
func ParseVersion(s string) (Version, error) {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Version{}, fmt.Errorf("advisory: not a version: %q", s)
	}
	return Version{atoi(m[1]), atoi(m[2]), atoi(m[3])}, nil
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s) // at most four digits, already matched
	return n
}

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// Line returns the release line of v.
func (v Version) Line() Line { return Line{v.Major, v.Minor} }

func (l Line) String() string { return fmt.Sprintf("%d.%d", l.Major, l.Minor) }

// Compare returns -1, 0 or 1.
func (v Version) Compare(o Version) int {
	for _, d := range [3]int{v.Major - o.Major, v.Minor - o.Minor, v.Patch - o.Patch} {
		if d < 0 {
			return -1
		}
		if d > 0 {
			return 1
		}
	}
	return 0
}

func (l Line) less(o Line) bool {
	return l.Major < o.Major || (l.Major == o.Major && l.Minor < o.Minor)
}

var tokenRe = regexp.MustCompile(`v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})`)

// versionTokens finds every MAJOR.MINOR.PATCH in free text such as "1.39.1, 1.38.4" or "1.36.12 1.37.8".
func versionTokens(s string) []Version {
	var out []Version
	for _, m := range tokenRe.FindAllStringSubmatch(s, 64) {
		out = append(out, Version{atoi(m[1]), atoi(m[2]), atoi(m[3])})
	}
	sortVersions(out)
	return out
}

func sortVersions(vs []Version) {
	sort.Slice(vs, func(i, j int) bool { return vs[i].Compare(vs[j]) < 0 })
}

var (
	termRe     = regexp.MustCompile(`(>=|<=|>|<|=)?\s*v?(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?`)
	rangeSepRe = regexp.MustCompile(`^[\s,]*$`)
)

type term struct {
	op string
	v  Version
}

// parseRange reads the GitHub "vulnerable_version_range" form: terms joined by commas or spaces, all of which must
// hold (">= 1.18.0, <1.40.0", ">=1.29 <1.31", "<1.40.0"). Anything else between the terms (commit ids, "||", words)
// is not understood and returns ok=false.
func parseRange(s string) ([]term, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	var out []term
	last := 0
	for _, m := range termRe.FindAllStringSubmatchIndex(s, 16) {
		if !rangeSepRe.MatchString(s[last:m[0]]) {
			return nil, false
		}
		last = m[1]
		v := Version{atoi(s[m[4]:m[5]]), atoi(s[m[6]:m[7]]), 0}
		if m[8] >= 0 {
			v.Patch = atoi(s[m[8]:m[9]])
		}
		op := "="
		if m[2] >= 0 {
			op = s[m[2]:m[3]]
		}
		out = append(out, term{op, v})
	}
	if len(out) == 0 || !rangeSepRe.MatchString(s[last:]) {
		return nil, false
	}
	return out, true
}

func rangeHolds(ts []term, v Version) bool {
	for _, t := range ts {
		c := v.Compare(t.v)
		ok := false
		switch t.op {
		case ">=":
			ok = c >= 0
		case ">":
			ok = c > 0
		case "<=":
			ok = c <= 0
		case "<":
			ok = c < 0
		case "=":
			ok = c == 0
		}
		if !ok {
			return false
		}
	}
	return true
}
