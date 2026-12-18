// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build redisint

package gate

import (
	"os"
	"testing"
	"time"
)

// BK-RV12: os scripts Lua do RedisRevocationStore contra um Redis de verdade. Só compila com a tag redisint:
//
//	POSSESSIO_TEST_REDIS=127.0.0.1:6379 go test -tags redisint -run TestRedisRevocationStoreReal ./gate/
//
// A CI da fila não sobe Redis; com a tag e sem a variável, o teste falha.
func TestRedisRevocationStoreReal(t *testing.T) {
	addr := os.Getenv("POSSESSIO_TEST_REDIS")
	if addr == "" {
		t.Fatal("com a tag redisint, POSSESSIO_TEST_REDIS (host:porta) é obrigatório")
	}
	r := NewRedisReplayCache(addr, "", 2)
	r.Timeout = time.Second
	revocationStoreScenario(t, &RedisRevocationStore{R: r})
}
