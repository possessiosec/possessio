// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package analysis

// Windows has no load average; the time and memory budgets still apply.
func loadAvg() (float64, bool) { return 0, false }
