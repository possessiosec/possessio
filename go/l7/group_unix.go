// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package l7

import (
	"fmt"
	"os"
	"syscall"
)

// groupOf is the group id of name inside r.
func groupOf(r *os.Root, name string) (int, error) {
	info, err := r.Stat(name)
	if err != nil {
		return 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("runtime root %s: no owner information", name)
	}
	return int(st.Gid), nil
}
