// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package pki

// lockFile fora de Unix: só o mutex do processo serializa; um publicador por host.
func lockFile(string) (func(), error) { return func() {}, nil }
