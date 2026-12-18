// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"time"

	"possessiosec.com/possessio/go/gate"
)

func redisSettings(lookup func(string) (string, bool), production bool) gate.RedisSettings {
	get := func(key string) string { v, _ := lookup(key); return v }
	return gate.RedisSettings{
		URL: get("POSSESSIO_REDIS_URL"), PasswordFile: get("POSSESSIO_REDIS_PASSWORD_FILE"),
		TLS: gate.TLSFiles{
			CA: get("POSSESSIO_REDIS_TLS_CA_FILE"), Cert: get("POSSESSIO_REDIS_TLS_CERT_FILE"), Key: get("POSSESSIO_REDIS_TLS_KEY_FILE"),
		},
		Production: production,
	}
}

func checkSSFRedis(lookup func(string) (string, bool), output io.Writer) int {
	// A preflight validates the production transport even on a lab host.
	r, err := gate.OpenRedis(redisSettings(lookup, true))
	if err != nil {
		_, _ = fmt.Fprintln(output, "SSF Redis preflight: FAIL: invalid production Redis configuration (rediss, named ACL user, password file and client TLS files required)")
		return 1
	}
	r.Timeout = 3 * time.Second
	if err := r.ProbeSSF(); err != nil {
		// ProbeSSF emits fixed stage names, not server responses or credentials.
		_, _ = fmt.Fprintf(output, "SSF Redis preflight: FAIL: %v\n", err)
		return 1
	}
	if _, err := fmt.Fprintln(output, "SSF Redis preflight: OK (mTLS, ACL and revocation read/write permissions)"); err != nil {
		return 1
	}
	return 0
}
