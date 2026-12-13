// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package tier decides which build tier a host needs (BK-N11, BK-N12).
package tier

import (
	"fmt"
	"strconv"
	"strings"
)

// Tiers.
const (
	Modern        = "modern"
	LegacyLinux   = "legacy-linux"
	LegacyWindows = "legacy-windows"
	Unsupported   = "unsupported"
)

// Windows builds: Server 2008 R2 is 7600, Server 2016 is 14393.
const (
	winFloor  = 7600
	winModern = 14393
)

func parts(release string) []int {
	var out []int
	for _, p := range strings.FieldsFunc(release, func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == '+' }) {
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

func less(a []int, b ...int) bool {
	for i := range b {
		x := 0
		if i < len(a) {
			x = a[i]
		}
		if x != b[i] {
			return x < b[i]
		}
	}
	return false
}

// Required returns the tier that a host with this kernel release (Linux) or
// version "major.minor.build" (Windows) must run.
func Required(goos, release string) string {
	p := parts(release)
	switch goos {
	case "linux":
		switch {
		case len(p) < 2 || less(p, 2, 6, 32):
			return Unsupported
		case less(p, 3, 2):
			return LegacyLinux
		}
		return Modern
	case "windows":
		if len(p) < 3 || p[2] < winFloor {
			return Unsupported
		}
		if p[2] < winModern {
			return LegacyWindows
		}
		return Modern
	}
	return Unsupported
}

// Error carries the reason the sensor refuses to start.
type Error struct{ Reason, Detail string }

func (e *Error) Error() string { return e.Reason + ": " + e.Detail }

// Check refuses a binary of the wrong tier for this host.
func Check(built, goos, release string) error {
	req := Required(goos, release)
	if req == Unsupported {
		return &Error{"unsupported_platform", fmt.Sprintf("%s %s is below the supported floor", goos, release)}
	}
	if req != built {
		return &Error{"tier_mismatch", fmt.Sprintf("binary is %s, host %s %s needs %s", built, goos, release, req)}
	}
	return nil
}
