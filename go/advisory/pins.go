// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"fmt"
	"regexp"
	"strings"
)

// EnvoyImage is the image repository the watch follows.
const EnvoyImage = "envoyproxy/envoy"

// LockFile is the lockfile of third-party images (BK-H21), relative to the repository root.
const LockFile = "deploy/hardening/images.lock"

// PinFiles are the files that copy an Envoy pin from the lockfile, the same list deploy/hardening/test/envoy-pin.test.sh
// checks against the floor version (BK-H24).
var PinFiles = []string{
	"deploy/hardening/compose/compose.production.yaml",
	"deploy/hardening/k8s/base/envoy.yaml",
	"deploy/lab/compose.yaml",
	"deploy/lab/bench/compose.yaml",
	"deploy/lab/legacy/compose.yaml",
	"deploy/lab/l7/lib.sh",
	"deploy/lab/l7/validate.sh",
	"deploy/waf/smoke.sh",
	"tools/edge/validate.sh",
}

// Pin is one Envoy line of the lockfile.
type Pin struct {
	Name    string // lock name, e.g. envoy, envoy-lab
	Tag     string // e.g. distroless-v1.36.13
	Digest  string // sha256:<64 hex>
	Version Version
}

// Ref is one reference envoyproxy/envoy:<tag>[@digest] in a pin file.
type Ref struct {
	File    string
	Line    int // 1-based
	Tag     string
	Digest  string // "" when the reference has no digest
	Version Version
}

var (
	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	refRe    = regexp.MustCompile(`envoyproxy/envoy:((?:distroless-)?v\d{1,4}\.\d{1,4}\.\d{1,4})(@sha256:[0-9a-f]{64})?`)
	floatRe  = regexp.MustCompile(`envoyproxy/envoy:(?:distroless-)?v\d{1,4}\.\d{1,4}-latest`)
)

// ParseLock returns the Envoy lines of the lockfile ("<name> <image> <tag> <digest>", # comments). A line naming the
// Envoy image with a tag that is not a fixed version or a digest that is not sha256 is an error: the watch must not
// silently skip a pin it cannot read.
func ParseLock(text string) ([]Pin, error) {
	var out []Pin
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") || len(f) < 2 || f[1] != EnvoyImage {
			continue
		}
		if len(f) != 4 {
			return nil, fmt.Errorf("advisory: %s:%d: expected 4 fields", LockFile, i+1)
		}
		v, err := ParseVersion(f[2])
		if err != nil {
			return nil, fmt.Errorf("advisory: %s:%d: tag %q is not a fixed version", LockFile, i+1, f[2])
		}
		if !digestRe.MatchString(f[3]) {
			return nil, fmt.Errorf("advisory: %s:%d: digest malformed", LockFile, i+1)
		}
		out = append(out, Pin{Name: f[0], Tag: f[2], Digest: f[3], Version: v})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("advisory: %s has no %s line", LockFile, EnvoyImage)
	}
	return out, nil
}

// ScanRefs lists the Envoy references of one file. A floating tag (vX.Y-latest) is returned as an error.
func ScanRefs(file, text string) ([]Ref, error) {
	var out []Ref
	for i, line := range strings.Split(text, "\n") {
		if floatRe.MatchString(line) {
			return nil, fmt.Errorf("advisory: %s:%d: floating Envoy tag", file, i+1)
		}
		for _, m := range refRe.FindAllStringSubmatch(line, -1) {
			v, err := ParseVersion(m[1])
			if err != nil {
				return nil, err
			}
			out = append(out, Ref{File: file, Line: i + 1, Tag: m[1], Digest: strings.TrimPrefix(m[2], "@"), Version: v})
		}
	}
	return out, nil
}

// Drift returns the references whose tag and digest are not a line of the lockfile.
func Drift(pins []Pin, refs []Ref) []Ref {
	var out []Ref
	for _, r := range refs {
		ok := false
		for _, p := range pins {
			if r.Tag == p.Tag && (r.Digest == "" || r.Digest == p.Digest) {
				ok = true
				break
			}
		}
		if !ok {
			out = append(out, r)
		}
	}
	return out
}

// TriageFile lists advisories already triaged by a human, relative to the repository root (BK-EX66).
const TriageFile = "deploy/hardening/advisories-triaged.txt"

// ParseTriaged reads "<GHSA id> <reason>" lines (# comments). A line without a reason or with a malformed id is an
// error: every silenced advisory carries why.
func ParseTriaged(text string) (map[string]string, error) {
	out := map[string]string{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, reason, _ := strings.Cut(line, " ")
		if !ghsaRe.MatchString(id) || strings.TrimSpace(reason) == "" {
			return nil, fmt.Errorf("advisory: %s:%d: expected \"<GHSA id> <reason>\"", TriageFile, i+1)
		}
		out[id] = strings.TrimSpace(reason)
	}
	return out, nil
}
