// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build redisint

package gate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Integração com Redis e PostgreSQL de verdade sobre mTLS (BK-H50), contra os contêineres que
// deploy/hardening/test/mtls.test.sh sobe com POSSESSIO_HARDENING_DOCKER=1. Roda só com a tag redisint; com a tag e
// sem as variáveis, falha em vez de se pular.
func TestIntegrationRealRedisAndPostgresOverMutualTLS(t *testing.T) {
	dir := os.Getenv("POSSESSIO_IT_TLS_DIR")
	if dir == "" {
		t.Fatal("POSSESSIO_IT_TLS_DIR ausente (rode deploy/hardening/test/mtls.test.sh com POSSESSIO_HARDENING_DOCKER=1)")
	}
	gateTLS := TLSFiles{CA: filepath.Join(dir, "gate/ca.crt"), Cert: filepath.Join(dir, "gate/gate.crt"), Key: filepath.Join(dir, "gate/gate.key")}

	r, err := OpenRedis(RedisSettings{URL: "rediss://possessio-gate@" + os.Getenv("POSSESSIO_IT_REDIS"),
		PasswordFile: filepath.Join(dir, "redis-password"), TLS: gateTLS, Production: true})
	if err != nil {
		t.Fatal(err)
	}
	r.Timeout = 3 * time.Second
	jti := time.Now().Format(time.RFC3339Nano)
	if first, err := r.FirstSeen("jkt-it", jti, time.Minute); err != nil || !first {
		t.Fatalf("Redis mTLS + ACL: %v %v", first, err)
	}
	if again, err := r.FirstSeen("jkt-it", jti, time.Minute); err != nil || again {
		t.Fatalf("replay no Redis real: %v %v", again, err)
	}
	// Sem certificado de cliente o Redis real recusa (tls-auth-clients yes).
	noCert, _ := ClientTLS(TLSFiles{CA: gateTLS.CA}, "")
	bare := NewRedisReplayCache(os.Getenv("POSSESSIO_IT_REDIS"), "x", 1)
	bare.Username, bare.TLS, bare.Timeout = "possessio-gate", noCert, 3*time.Second
	if _, err := bare.FirstSeen("jkt-it", jti+"-2", time.Minute); err == nil {
		t.Fatal("Redis real aceitou cliente sem certificado")
	}

	jdbc := "jdbc:postgresql://" + os.Getenv("POSSESSIO_IT_POSTGRES") + "/possessio?user=possessio_gate&sslmode=verify-full" +
		"&sslrootcert=" + gateTLS.CA + "&sslcert=" + gateTLS.Cert + "&sslkey=" + gateTLS.Key
	pg, err := PostgresURL(PostgresSettings{JDBC: jdbc, PasswordFile: filepath.Join(dir, "postgres-password"), Production: true})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewPostgresRegistry(pg)
	if err != nil {
		t.Fatal(err)
	}
	if bound, err := reg.HasBoundDevice("sub-que-nao-existe"); err != nil || bound {
		t.Fatalf("PostgreSQL verify-full com certificado de cliente: %v %v", bound, err)
	}
}
