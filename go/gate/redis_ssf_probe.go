// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// ProbeSSF checks the Redis operations and key permissions required by the
// SSF receiver. It uses short-lived, random canary keys, never account/session
// identifiers, and closes its connection instead of populating the replay pool.
// Intended for an explicit operator preflight, not a recurring health check.
func (r *RedisReplayCache) ProbeSSF() error {
	if r == nil || r.Timeout <= 0 {
		return fmt.Errorf("%w: invalid Redis probe configuration", ErrUnavailable)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("%w: could not generate Redis canary", ErrUnavailable)
	}
	suffix := "preflight:" + hex.EncodeToString(nonce[:])
	c, err := r.take()
	if err != nil {
		return fmt.Errorf("%w: Redis SSF connection, TLS or authentication failed", ErrUnavailable)
	}
	defer func() { _ = c.c.Close() }()

	const ttl = "60000"
	const eval = `local v=redis.call('GET',KEYS[1]); if v then return 0 end; local ok=redis.call('SET',KEYS[1],ARGV[1],'PX',ARGV[2],'NX'); if ok then return 1 end; return 0`
	for _, check := range []struct {
		prefix, purpose string
		script          bool
	}{
		{"jti", "event deduplication", false},
		{"sid", "session revocation", false},
		{"cut", "subject cutoff", true},
		{"state", "account state", true},
	} {
		key := "possessio:ssf:" + check.prefix + ":" + suffix
		var writeOK bool
		if check.script {
			v, nilVal, err := c.command("EVAL", eval, "1", key, suffix, ttl)
			writeOK = err == nil && !nilVal && v == "1"
		} else {
			v, nilVal, err := c.command("SET", key, suffix, "PX", ttl, "NX")
			writeOK = err == nil && !nilVal && v == "OK"
		}
		if !writeOK {
			return fmt.Errorf("%w: Redis SSF %s write check failed", ErrUnavailable, check.purpose)
		}
		v, nilVal, err := c.command("GET", key)
		if err != nil || nilVal || v != suffix {
			return fmt.Errorf("%w: Redis SSF %s read check failed", ErrUnavailable, check.purpose)
		}
	}
	return nil
}
