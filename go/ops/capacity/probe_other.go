// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !darwin

package capacity

func diskInodes(dir string) (int64, int64, int64, int64, error) { return noDiskProbe(dir) }

func memory() (int64, int64, error) { return noMemoryProbe() }
