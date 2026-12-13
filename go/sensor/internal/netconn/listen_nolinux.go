// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package netconn

// Listening is not available here: flow directions are reported as unknown.
func Listening() (map[uint16]bool, error) { return nil, ErrUnsupported }
