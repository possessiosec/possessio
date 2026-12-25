// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Advisory is one published GitHub security advisory of a project, reduced to what the watch decides on.
type Advisory struct {
	ID        string // GHSA id
	CVE       string // may be empty
	URL       string
	Summary   string
	Severity  string // critical, high, medium, low, or "" when GitHub has none
	CVSS      float64
	Published time.Time
	Withdrawn bool
	Affected  []Affected
}

// Affected is one entry of the advisory's "vulnerabilities" list: a version range and the fixed versions, both as
// GitHub writes them (free text).
type Affected struct {
	Package string // package name as GitHub writes it; may be empty
	Range   string
	Patched string
}

// Release is one GitHub release of a project.
type Release struct {
	Tag        string
	Version    Version
	Published  time.Time
	Prerelease bool
	Body       string
	Assets     map[string]string // asset name → sha256:<hex> as GitHub computed it on upload; absent when it gives none
}

var (
	ghsaRe = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
	cveRe  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
)

// MaxSource is the largest advisory or release document accepted, per page.
const MaxSource = 8 << 20

// ParseAdvisories reads the JSON list returned by GET /repos/{owner}/{repo}/security-advisories (or a fixture with
// the same members) through the strict parser. Members the watch does not use are ignored; a member it uses with
// the wrong type refuses the whole list, so a changed API never turns into "nothing pending".
func ParseAdvisories(text string) ([]Advisory, error) {
	if len(text) > MaxSource {
		return nil, errors.New("advisory: advisories document too large")
	}
	v, err := jsonstrict.ParseValue(text)
	if err != nil {
		return nil, fmt.Errorf("advisory: advisories: %w", err)
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("advisory: advisories: not a list")
	}
	out := make([]Advisory, 0, len(list))
	for i, item := range list {
		o, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("advisory: advisories[%d]: not an object", i)
		}
		a, err := parseAdvisory(o)
		if err != nil {
			return nil, fmt.Errorf("advisory: advisories[%d]: %w", i, err)
		}
		out = append(out, a)
	}
	return out, nil
}

func parseAdvisory(o map[string]any) (Advisory, error) {
	var a Advisory
	var err error
	if a.ID, err = str(o, "ghsa_id", true); err != nil {
		return a, err
	}
	if !ghsaRe.MatchString(a.ID) {
		return a, errors.New("ghsa_id malformed")
	}
	if a.CVE, err = str(o, "cve_id", false); err != nil {
		return a, err
	}
	if a.CVE != "" && !cveRe.MatchString(a.CVE) {
		return a, errors.New("cve_id malformed")
	}
	if a.URL, err = str(o, "html_url", false); err != nil {
		return a, err
	}
	if a.Summary, err = str(o, "summary", false); err != nil {
		return a, err
	}
	if a.Severity, err = str(o, "severity", false); err != nil {
		return a, err
	}
	if a.Severity == "unknown" { // how the advisory database says it has none
		a.Severity = ""
	}
	switch a.Severity {
	case "critical", "high", "medium", "low", "":
	default:
		return a, errors.New("severity unknown")
	}
	ps, err := str(o, "published_at", true)
	if err != nil {
		return a, err
	}
	if a.Published, err = time.Parse(time.RFC3339, ps); err != nil {
		return a, errors.New("published_at malformed")
	}
	w, err := str(o, "withdrawn_at", false)
	if err != nil {
		return a, err
	}
	a.Withdrawn = w != ""
	if c, ok := o["cvss"].(map[string]any); ok {
		switch s := c["score"].(type) {
		case float64:
			a.CVSS = s
		case int64:
			a.CVSS = float64(s)
		}
	}
	vulns, present := o["vulnerabilities"]
	if present && vulns != nil {
		list, ok := vulns.([]any)
		if !ok {
			return a, errors.New("vulnerabilities: not a list")
		}
		for _, item := range list {
			e, ok := item.(map[string]any)
			if !ok {
				return a, errors.New("vulnerabilities: entry not an object")
			}
			r, err := str(e, "vulnerable_version_range", false)
			if err != nil {
				return a, err
			}
			p, err := str(e, "patched_versions", false)
			if err != nil {
				return a, err
			}
			if p == "" { // the advisory database names it in the singular, one version per entry
				if p, err = str(e, "first_patched_version", false); err != nil {
					return a, err
				}
			}
			var name string
			if pkg, ok := e["package"].(map[string]any); ok {
				if name, err = str(pkg, "name", false); err != nil {
					return a, err
				}
			}
			a.Affected = append(a.Affected, Affected{Package: name, Range: r, Patched: p})
		}
	}
	return a, nil
}

// ParseReleases reads the JSON list returned by GET /repos/{owner}/{repo}/releases. Drafts and tags that are not a
// plain MAJOR.MINOR.PATCH are left out.
func ParseReleases(text string) ([]Release, error) {
	if len(text) > MaxSource {
		return nil, errors.New("advisory: releases document too large")
	}
	v, err := jsonstrict.ParseValue(text)
	if err != nil {
		return nil, fmt.Errorf("advisory: releases: %w", err)
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("advisory: releases: not a list")
	}
	var out []Release
	for i, item := range list {
		o, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("advisory: releases[%d]: not an object", i)
		}
		tag, err := str(o, "tag_name", true)
		if err != nil {
			return nil, fmt.Errorf("advisory: releases[%d]: %w", i, err)
		}
		if b, _ := o["draft"].(bool); b {
			continue
		}
		ver, err := ParseVersion(tag)
		if err != nil {
			continue // not a release tag of the form vMAJOR.MINOR.PATCH
		}
		r := Release{Tag: tag, Version: ver}
		r.Prerelease, _ = o["prerelease"].(bool)
		ps, err := str(o, "published_at", true)
		if err != nil {
			return nil, fmt.Errorf("advisory: releases[%d]: %w", i, err)
		}
		if r.Published, err = time.Parse(time.RFC3339, ps); err != nil {
			return nil, fmt.Errorf("advisory: releases[%d]: published_at malformed", i)
		}
		if r.Body, err = str(o, "body", false); err != nil {
			return nil, fmt.Errorf("advisory: releases[%d]: %w", i, err)
		}
		if r.Assets, err = parseAssets(o["assets"]); err != nil {
			return nil, fmt.Errorf("advisory: releases[%d]: %w", i, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func parseAssets(v any) (map[string]string, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("assets: not a list")
	}
	out := map[string]string{}
	for _, item := range list {
		o, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("assets: entry not an object")
		}
		name, err := str(o, "name", true)
		if err != nil {
			return nil, err
		}
		d, err := str(o, "digest", false)
		if err != nil {
			return nil, err
		}
		if digestRe.MatchString(d) {
			out[name] = d
		}
	}
	return out, nil
}

// str reads a string member; absent or null is "" (an error when required), any other type is an error.
func str(o map[string]any, k string, required bool) (string, error) {
	v, ok := o[k]
	if !ok || v == nil {
		if required {
			return "", fmt.Errorf("%s missing", k)
		}
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%s: not a string", k)
	}
	if required && s == "" {
		return "", fmt.Errorf("%s empty", k)
	}
	return s, nil
}
