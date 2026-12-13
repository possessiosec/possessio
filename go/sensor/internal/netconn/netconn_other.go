// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !windows

package netconn

// Established is not available on this platform.
func Established() ([]Conn, error) { return nil, ErrUnsupported }
