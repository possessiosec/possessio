// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !darwin

package capacity

import "errors"

func memory() (int64, int64, error) { return 0, 0, errors.New("capacity: sistema sem sonda") }
