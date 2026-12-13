// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package ops

// load1 is unknown outside Linux (development hosts only).
func load1() float64 { return -1 }
