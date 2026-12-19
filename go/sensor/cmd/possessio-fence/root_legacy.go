// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !go1.25

package main

import "os"

// Abaixo de Go 1.25 (níveis legados de BK-N11) o diretório de estado é o legacyRoot de legacy_root.go.
type stateRoot = legacyRoot

func openStateRoot(dir string) (*stateRoot, error) { return openLegacyRoot(dir) }

func openInDir(path string) (*os.File, error) { return legacyOpenInDir(path) }
