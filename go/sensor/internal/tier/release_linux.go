// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package tier

import (
	"os"
	"strings"
)

// HostRelease returns the running kernel release.
func HostRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
