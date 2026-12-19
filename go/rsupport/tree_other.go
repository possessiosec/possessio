// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package rsupport

// descendants: the bridge runs on Linux; elsewhere only the group is killed.
func descendants(int) []int { return nil }
