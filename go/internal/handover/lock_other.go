// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package handover

import "os"

// tryLock: nowhere outside Unix do two instances share a directory.
func tryLock(*os.File) (bool, error) { return true, nil }
