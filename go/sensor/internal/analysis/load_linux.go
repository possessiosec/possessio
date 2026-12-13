// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package analysis

import (
	"os"
	"strconv"
	"strings"
)

func loadAvg() (float64, bool) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	return v, err == nil
}
