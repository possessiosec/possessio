// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisory

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Unresolved is written in the digest column of the lockfile when the new digest was not resolved. The format gate
// (pin-digests.sh --verify-format, BK-H21) refuses it, so an unresolved patch cannot pass review by accident.
const Unresolved = "-"

// NewTag keeps the tag prefix of a pin (for example "distroless-v") and puts the target version after it; a plain
// version stays plain.
func NewTag(old string, to Version) string {
	i := strings.LastIndex(old, "v")
	if i < 0 {
		return to.String()
	}
	return old[:i+1] + to.String()
}

// Change is one file the patch rewrites.
type Change struct {
	File     string
	Old, New string
}

// PlanPatch rewrites the lockfile and the pin files from the pins to the target. digests maps each new tag to its
// resolved digest; a missing tag keeps the digest unresolved (Unresolved in the lockfile, no @digest elsewhere).
// files maps a path to its current text; the lockfile must be among them.
func PlanPatch(pins []Pin, to Version, files map[string]string, digests map[string]string) ([]Change, error) {
	lock, ok := files[LockFile]
	if !ok {
		return nil, errors.New("advisory: lockfile text missing")
	}
	type swap struct{ oldTag, oldDigest, newTag, newDigest string }
	var swaps []swap
	for _, p := range pins {
		if p.Version.Compare(to) >= 0 {
			continue
		}
		nt := NewTag(p.Tag, to)
		nd := digests[nt]
		if nd != "" && !digestRe.MatchString(nd) {
			return nil, fmt.Errorf("advisory: resolved digest for %s malformed", nt)
		}
		swaps = append(swaps, swap{p.Tag, p.Digest, nt, nd})
	}
	if len(swaps) == 0 {
		return nil, nil
	}

	var out []Change
	// Lockfile: only the Envoy lines, tag and digest columns.
	lines := strings.Split(lock, "\n")
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) != 4 || f[1] != EnvoyImage {
			continue
		}
		for _, s := range swaps {
			if f[2] == s.oldTag && f[3] == s.oldDigest {
				d := s.newDigest
				if d == "" {
					d = Unresolved
				}
				line = strings.Replace(line, s.oldTag, s.newTag, 1)
				line = strings.Replace(line, s.oldDigest, d, 1)
				lines[i] = line
			}
		}
	}
	if nl := strings.Join(lines, "\n"); nl != lock {
		out = append(out, Change{LockFile, lock, nl})
	}

	paths := make([]string, 0, len(files))
	for p := range files {
		if p != LockFile {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		text := files[p]
		nt := text
		for _, s := range swaps {
			repl := EnvoyImage + ":" + s.newTag
			if s.newDigest != "" {
				repl += "@" + s.newDigest
			}
			nt = strings.ReplaceAll(nt, EnvoyImage+":"+s.oldTag+"@"+s.oldDigest, repl)
		}
		if nt != text {
			out = append(out, Change{p, text, nt})
		}
	}
	return out, nil
}

// UnifiedDiff renders the changes as a git-style unified diff with three lines of context. The changes only replace
// lines (same line count), which is all PlanPatch produces.
func UnifiedDiff(changes []Change) (string, error) {
	var b strings.Builder
	for _, c := range changes {
		ol, nl := strings.Split(c.Old, "\n"), strings.Split(c.New, "\n")
		if len(ol) != len(nl) {
			return "", fmt.Errorf("advisory: %s: line count changed", c.File)
		}
		if !strings.HasSuffix(c.Old, "\n") {
			return "", fmt.Errorf("advisory: %s: no newline at end of file", c.File)
		}
		var diff []int
		for i := range ol {
			if ol[i] != nl[i] {
				diff = append(diff, i)
			}
		}
		if len(diff) == 0 {
			continue
		}
		fmt.Fprintf(&b, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n", c.File, c.File, c.File, c.File)
		// The last element after a trailing newline is an empty pseudo-line; it is never context.
		n := len(ol)
		if n > 0 && ol[n-1] == "" {
			n--
		}
		const ctx = 3
		for i := 0; i < len(diff); {
			j := i
			for j+1 < len(diff) && diff[j+1]-diff[j] <= 2*ctx {
				j++
			}
			from := max(diff[i]-ctx, 0)
			to := min(diff[j]+ctx, n-1)
			size := to - from + 1
			fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", from+1, size, from+1, size)
			changed := map[int]bool{}
			for _, k := range diff[i : j+1] {
				changed[k] = true
			}
			for k := from; k <= to; k++ {
				if changed[k] {
					fmt.Fprintf(&b, "-%s\n", ol[k])
					fmt.Fprintf(&b, "+%s\n", nl[k])
				} else {
					fmt.Fprintf(&b, " %s\n", ol[k])
				}
			}
			i = j + 1
		}
	}
	return b.String(), nil
}
