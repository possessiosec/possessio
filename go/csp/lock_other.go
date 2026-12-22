// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package csp

// lockFile: the edge runs on Linux; elsewhere (tests, tooling) there is one writer.
func lockFile(string) (func(), error) { return func() {}, nil }
