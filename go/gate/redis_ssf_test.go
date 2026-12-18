// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/ssfrecv"
)

var _ ssfrecv.Store = (*RedisRevocationStore)(nil)

// revocationStoreScenario é o contrato do Store no Redis (BK-RV12): jti uma vez só, corte que só sobe, estado da
// conta em que o mais novo vence e sessão revogada. Roda contra o Redis falso abaixo e, com a tag redisint, contra um
// Redis de verdade (redis_ssf_int_test.go).
func revocationStoreScenario(t *testing.T, s *RedisRevocationStore) {
	t.Helper()
	sub := "t-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if seen, err := s.SeenSET(sub); err != nil || seen {
		t.Fatal("jti novo visto", seen, err)
	}
	if first, err := s.FirstSET(sub, time.Minute); err != nil || !first {
		t.Fatal(first, err)
	}
	if seen, err := s.SeenSET(sub); err != nil || !seen {
		t.Fatal("jti gravado não visto", seen, err)
	}
	if first, _ := s.FirstSET(sub, time.Minute); first {
		t.Fatal("jti repetido aceito como novo")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.Cut(sub, 100, time.Minute))
	must(s.Cut(sub, 50, time.Minute))
	must(s.SetBlocked(sub, true, 200))
	must(s.SetBlocked(sub, false, 150))
	must(s.RevokeSession(sub+"-s", time.Minute))
	cut, blocked, srev, err := s.Marks(sub, sub+"-s")
	if err != nil || cut != 100 || !blocked || !srev {
		t.Fatalf("cut=%d blocked=%v sessão=%v err=%v", cut, blocked, srev, err)
	}
	must(s.Cut(sub, 120, time.Minute))
	must(s.SetBlocked(sub, false, 300))
	cut, blocked, srev, err = s.Marks(sub, "")
	if err != nil || cut != 120 || blocked || srev {
		t.Fatalf("depois do enable: cut=%d blocked=%v sessão=%v err=%v", cut, blocked, srev, err)
	}
}

// fakeSSFRedis atende GET, SET [NX] [PX ms] e EVAL dos dois scripts do RedisRevocationStore, com a mesma regra
// escrita em Go. Confere a parte Go (comandos, chaves, leitura das respostas); os scripts Lua em si só rodam no
// teste com a tag redisint. Script desconhecido é erro.
func fakeSSFRedis(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() }) // o Accept do laço termina com o fechamento
	var mu sync.Mutex
	kv := map[string]string{}
	bulk := func(v string, ok bool) string {
		if !ok {
			return "$-1\r\n"
		}
		return "$" + strconv.Itoa(len(v)) + "\r\n" + v + "\r\n"
	}
	num := func(s string) int64 {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Errorf("número %q: %v", s, err)
		}
		return n
	}
	handle := func(args []string) string {
		mu.Lock()
		defer mu.Unlock()
		switch strings.ToUpper(args[0]) {
		case "GET":
			v, ok := kv[args[1]]
			return bulk(v, ok)
		case "SET":
			nx := false
			for _, a := range args[3:] {
				if strings.EqualFold(a, "NX") {
					nx = true
				}
			}
			if _, ok := kv[args[1]]; nx && ok {
				return "$-1\r\n"
			}
			kv[args[1]] = args[2]
			return "+OK\r\n"
		case "EVAL":
			key, a1, a2 := args[3], args[4], args[5]
			c, has := kv[key]
			switch args[1] {
			case luaCut:
				if !has || num(c) < num(a1) {
					kv[key] = a1
					return ":1\r\n"
				}
				return ":0\r\n"
			case luaState:
				if has && num(c[2:]) > num(a2) {
					return ":0\r\n"
				}
				kv[key] = a1 + ":" + a2
				return ":1\r\n"
			}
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
	return lis.Addr().String()
}

// BK-RV12: a lógica Go do RedisRevocationStore contra o Redis falso.
func TestRedisRevocationStoreFake(t *testing.T) {
	r := NewRedisReplayCache(fakeSSFRedis(t), "", 2)
	r.Timeout = time.Second
	revocationStoreScenario(t, &RedisRevocationStore{R: r})
}
