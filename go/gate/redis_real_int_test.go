// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build redisint

package gate

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// CX02: o transporte de produção (OpenRedis, Production) fala com um Redis real por nome de host resolvido, em TLS
// mútuo e com ACL, e o FirstSeen grava a primeira vez e deduplica a segunda. Roda só com a tag redisint, contra o
// serviço isolado de laboratório; sem as variáveis, falha em vez de passar em branco:
//
//	POSSESSIO_IT_TLS_DIR=... POSSESSIO_IT_REDIS_HOSTNAME=localhost:<porta> go test -tags redisint -run RedisResolved ./gate/
func TestIntegrationRedisResolvedHostnameOverMutualTLS(t *testing.T) {
	dir, addr := os.Getenv("POSSESSIO_IT_TLS_DIR"), os.Getenv("POSSESSIO_IT_REDIS_HOSTNAME")
	if dir == "" || addr == "" {
		t.Fatal("defina POSSESSIO_IT_TLS_DIR e POSSESSIO_IT_REDIS_HOSTNAME (laboratório Redis isolado)")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "localhost" {
		t.Fatal("use a loopback hostname and an explicit Redis test port")
	}
	r, err := OpenRedis(RedisSettings{
		URL:          "rediss://possessio-gate@" + addr,
		PasswordFile: filepath.Join(dir, "redis-password"),
		TLS: TLSFiles{
			CA: filepath.Join(dir, "gate", "ca.crt"), Cert: filepath.Join(dir, "gate", "gate.crt"),
			Key: filepath.Join(dir, "gate", "gate.key"),
		},
		Production: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.Timeout = 3 * time.Second
	jti := time.Now().UTC().Format(time.RFC3339Nano)
	if first, err := r.FirstSeen("redis-loopback", jti, time.Minute); err != nil || !first {
		t.Fatalf("first write through the gateway: first=%t err=%v", first, err)
	}
	if first, err := r.FirstSeen("redis-loopback", jti, time.Minute); err != nil || first {
		t.Fatalf("second write was not deduplicated: first=%t err=%v", first, err)
	}
}
