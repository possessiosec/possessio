// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !windows

// Package hostprio lowers the sensor's CPU and I/O priority (BK-N22).
package hostprio

// Lower is a no-op outside the coverage goal.
func Lower() error { return nil }
