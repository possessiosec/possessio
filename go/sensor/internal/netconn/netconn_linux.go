// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package netconn

import (
	"os"
	"path/filepath"
)

// Established reads /proc/net/tcp and /proc/net/tcp6. A missing tcp6
// (IPv6 disabled) is not an error.
func Established() ([]Conn, error) {
	var out []Conn
	var firstErr error
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(filepath.Clean(p)) // /proc/net/tcp ou tcp6, fixos
		if err != nil {
			if p == "/proc/net/tcp" {
				firstErr = err
			}
			continue
		}
		cs, err := ParseProc(f)
		_ = f.Close() // só leitura
		if err != nil && firstErr == nil {
			firstErr = err
		}
		out = append(out, cs...)
	}
	return out, firstErr
}

// Listening reads the LISTEN ports from /proc/net/tcp and /proc/net/tcp6.
func Listening() (map[uint16]bool, error) {
	out := map[uint16]bool{}
	var firstErr error
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(filepath.Clean(p)) // /proc/net/tcp ou tcp6, fixos
		if err != nil {
			if p == "/proc/net/tcp" {
				firstErr = err
			}
			continue
		}
		ps, err := ParseListen(f)
		_ = f.Close() // só leitura
		if err != nil && firstErr == nil {
			firstErr = err
		}
		for k := range ps {
			out[k] = true
		}
	}
	return out, firstErr
}
