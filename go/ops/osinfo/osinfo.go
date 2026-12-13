// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package osinfo says when the host's operating system stops receiving
// security updates (S-0055, BK-LG34). The installer refuses a system past
// its end of support; a host that runs for years crosses that date later,
// and this package lets the agent warn well before.
package osinfo

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Release is the host system from os-release.
type Release struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Pretty  string `json:"pretty,omitempty"`
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// ParseRelease reads os-release text without executing it.
func ParseRelease(r io.Reader) (Release, error) {
	var rel Release
	sc := bufio.NewScanner(io.LimitReader(r, 16<<10))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "ID":
			rel.ID = unquote(v)
		case "VERSION_ID":
			rel.Version = unquote(v)
		case "PRETTY_NAME":
			rel.Pretty = unquote(v)
		}
	}
	if rel.ID == "" || rel.Version == "" {
		return rel, errors.New("osinfo: os-release sem ID ou VERSION_ID")
	}
	return rel, sc.Err()
}

// Entry is one line of the support table.
type Entry struct {
	ID, Version string
	EOL         time.Time
}

var tokRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// ParseTable reads "id version YYYY-MM-DD" lines; # starts a comment.
func ParseTable(r io.Reader) ([]Entry, error) {
	var out []Entry
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) != 3 || !tokRe.MatchString(f[0]) || !tokRe.MatchString(f[1]) {
			return nil, fmt.Errorf("osinfo: linha inválida %q", ln)
		}
		d, err := time.Parse("2006-01-02", f[2])
		if err != nil {
			return nil, fmt.Errorf("osinfo: data inválida %q", ln)
		}
		out = append(out, Entry{f[0], f[1], d})
	}
	return out, sc.Err()
}

// EOL finds the end of support of a release with the installer's rule: the
// exact version, the major, or major.minor.
func EOL(table []Entry, rel Release) (time.Time, bool) {
	parts := strings.SplitN(rel.Version, ".", 3)
	major := parts[0]
	minor := major
	if len(parts) > 1 {
		minor = parts[0] + "." + parts[1]
	}
	for _, e := range table {
		if e.ID == rel.ID && (e.Version == rel.Version || e.Version == major || e.Version == minor) {
			return e.EOL, true
		}
	}
	return time.Time{}, false
}
