// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCheckSSFRedisRequiresProductionTransport(t *testing.T) {
	for _, url := range []string{"", "redis://127.0.0.1:6379", "rediss://user:lab-secret@127.0.0.1:6379"} {
		lookup := func(key string) (string, bool) {
			return url, key == "POSSESSIO_REDIS_URL"
		}
		var out bytes.Buffer
		if rc := checkSSFRedis(lookup, &out); rc != 1 || !strings.Contains(out.String(), "FAIL") ||
			strings.Contains(out.String(), "lab-secret") {
			t.Fatalf("expected sanitized configuration failure, exit=%d, output=%q", rc, out.String())
		}
	}
}
