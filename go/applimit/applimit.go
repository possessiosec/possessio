// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package applimit holds the product ceiling on protected applications behind one edge (BK-CD92): the one number the
// console, possessio-cfban and the ban's host list check. The installer's shell scripts read the same number from
// deploy/container/lib/apps-max.sh (POSSESSIO_APPS_MAX); TestShellCeilingMatches keeps the two equal.
//
// A license may allow fewer applications (license.Limits.MaxApps, go/license); it never raises this ceiling.
package applimit

import (
	"regexp"
	"strconv"
)

// Max is the most applications one apps.env may declare (POSSESSIO_APPS=1..Max). 128 keeps the edge configuration
// (one virtual host and one destination per application) and the gate's route list measured on a small host
// (spec/suite/apps-ceiling.md), and the ban's host list inside the custom rules Cloudflare allows (BK-BAN36).
const Max = 128

// indexRe is the form of n in POSSESSIO_APP_n_*: decimal, no leading zero, up to three digits.
var indexRe = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)

// Index reads n of POSSESSIO_APP_n_*, or the count POSSESSIO_APPS: 1..Max, written without a leading zero. Anything
// else is refused.
func Index(s string) (int, bool) {
	if !indexRe.MatchString(s) {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > Max {
		return 0, false
	}
	return n, true
}

// Count reports whether n is a valid POSSESSIO_APPS: 1..Max.
func Count(n int) bool { return n >= 1 && n <= Max }
