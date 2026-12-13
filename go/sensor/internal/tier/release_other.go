// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !windows

package tier

// HostRelease is empty on platforms outside the coverage goal.
func HostRelease() string { return "" }
