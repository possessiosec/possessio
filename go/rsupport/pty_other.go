// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package rsupport

import (
	"errors"
	"os"
)

// The bridge runs on Linux servers; elsewhere (tests on a workstation)
// commands run without a terminal.
func openPTY() (*os.File, *os.File, error) { return nil, nil, errors.New("no terminal on this system") }

func setSize(*os.File, winsize) {}
