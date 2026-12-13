// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"fmt"
	"os/user"
	"strconv"
)

// ParseGroup reads the -group of possessio-l7 runtime: "" is -1 (the group of the runtime root), a number is a gid,
// anything else a group name looked up on this host.
func ParseGroup(s string) (int, error) {
	if s == "" {
		return -1, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n < 0 {
			return 0, fmt.Errorf("group %q: negative gid", s)
		}
		return n, nil
	}
	g, err := user.LookupGroup(s)
	if err != nil {
		return 0, fmt.Errorf("group %q: %w", s, err)
	}
	return strconv.Atoi(g.Gid)
}
