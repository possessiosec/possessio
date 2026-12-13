// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package l7

import "os"

// groupOf: no POSIX groups here; -1 leaves the group alone.
func groupOf(*os.Root, string) (int, error) { return -1, nil }
