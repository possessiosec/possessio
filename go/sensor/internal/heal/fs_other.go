// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package heal

import "errors"

// ErrUnsupported is returned everywhere but Linux: possessio-heal needs the Linux openat family to write
// without following links; other systems are out of the first version
// (host-containment.md §9).
var ErrUnsupported = errors.New("heal: only Linux is supported")

// PrepareQuarantine is not available here.
func PrepareQuarantine(string, []Root) error { return ErrUnsupported }

// NewFS is not available here.
func NewFS(string) (FS, error) { return nil, ErrUnsupported }
