// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bufio"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// probeRedis é um Redis falso com ACL de brinquedo: allow decide, por comando e chave, se a operação passa ou volta
// NOPERM, como um usuário ACL do Redis. Guarda as chaves gravadas para o teste conferir o que a pré-verificação tocou.
func probeRedis(t *testing.T, allow func(cmd, key string) bool) (string, *sync.Map) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() }) // o Accept do laço termina com o fechamento
	var kv sync.Map
	handle := func(args []string) string {
		cmd := strings.ToUpper(args[0])
		key := ""
		switch cmd {
		case "GET", "SET":
			key = args[1]
		case "EVAL":
			key = args[3]
		}
		if !allow(cmd, key) {
			return "-NOPERM this user has no permissions to run the '" + strings.ToLower(cmd) + "' command\r\n"
		}
		switch cmd {
		case "GET":
			v, ok := kv.Load(key)
			if !ok {
				return "$-1\r\n"
			}
			s := v.(string)
			return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n"
		case "SET":
			if _, loaded := kv.LoadOrStore(key, args[2]); loaded {
				return "$-1\r\n"
			}
			return "+OK\r\n"
		case "EVAL":
			if _, loaded := kv.LoadOrStore(key, args[4]); loaded {
				return ":0\r\n"
			}
			return ":1\r\n"
		}
		return "-ERR comando desconhecido\r\n"
	}
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }() // conexão de teste; o cliente já leu a resposta
				r := bufio.NewReader(c)
				for {
					args, err := readRESP(r)
					if err != nil {
						return
					}
					if _, err := c.Write([]byte(handle(args))); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return lis.Addr().String(), &kv
}

// BK-RV12: a pré-verificação passa só com GET, SET e EVAL nos quatro espaços de chaves do SSF, diz a etapa que
// falhou e só grava chaves canário aleatórias com prefixo de pré-verificação, nunca uma chave de revogação real.
func TestProbeSSF(t *testing.T) {
	ssf := func(key string) bool { return strings.HasPrefix(key, "possessio:ssf:") }
	for _, tc := range []struct {
		name  string
		allow func(cmd, key string) bool
		stage string
	}{
		{"completo", func(cmd, key string) bool { return ssf(key) }, ""},
		{"sem EVAL", func(cmd, key string) bool { return cmd != "EVAL" && ssf(key) }, "subject cutoff write check failed"},
		{"só jti", func(cmd, key string) bool { return strings.HasPrefix(key, "possessio:ssf:jti:") }, "session revocation write check failed"},
		{"sem GET", func(cmd, key string) bool { return cmd != "GET" && ssf(key) }, "event deduplication read check failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, kv := probeRedis(t, tc.allow)
			r := NewRedisReplayCache(addr, "", 2)
			r.Timeout = time.Second
			err := r.ProbeSSF()
			if tc.stage == "" {
				if err != nil {
					t.Fatalf("ACL completa recusada: %v", err)
				}
			} else if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), tc.stage) {
				t.Fatalf("esperava falha em %q: %v", tc.stage, err)
			}
			kv.Range(func(k, _ any) bool {
				parts := strings.SplitN(k.(string), ":", 4)
				if len(parts) != 4 || !strings.HasPrefix(parts[3], "preflight:") || len(parts[3]) != len("preflight:")+32 {
					t.Errorf("pré-verificação gravou fora das chaves canário: %q", k)
				}
				return true
			})
		})
	}
}
