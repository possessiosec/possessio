// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package gate

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// BK-E44: a troca do Redis fecha as conexões ociosas do gate. O primeiro pedido depois dela usa uma nova, em vez de
// recusar um pedido bom; uma conexão ociosa e viva continua sendo reaproveitada.
func TestRedisReplacedWhileIdle(t *testing.T) {
	p := newPKI(t)
	secure, _ := tlsRedis(t, p)
	files := p.issue(t, "gate", "spiffe://example.org/possessio/gate")
	client, err := ClientTLS(files, "redis.test")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	for name, tc := range map[string]struct {
		lis net.Listener
		cfg *tls.Config
	}{"texto claro": {plain, nil}, "TLS": {secure, client}} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var open []net.Conn
			go func() {
				for {
					c, err := tc.lis.Accept()
					if err != nil {
						return
					}
					mu.Lock()
					open = append(open, c)
					mu.Unlock()
					go func() {
						r := bufio.NewReader(c)
						for { // SET k 1 NX PX ms: 13 linhas
							for range 13 {
								if _, err := r.ReadString('\n'); err != nil {
									return
								}
							}
							if _, err := io.WriteString(c, "+OK\r\n"); err != nil {
								return
							}
						}
					}()
				}
			}()
			r := NewRedisReplayCache(tc.lis.Addr().String(), "", 4)
			r.TLS, r.Timeout = tc.cfg, 2*time.Second
			seen := func(jti string) {
				t.Helper()
				if ok, err := r.FirstSeen("jkt", jti, time.Minute); err != nil || !ok {
					t.Fatalf("%s: %v %v", jti, ok, err)
				}
			}
			conns := func() int { mu.Lock(); defer mu.Unlock(); return len(open) }
			seen("a")
			seen("b")
			if n := conns(); n != 1 {
				t.Fatalf("a conexão viva não foi reaproveitada: %d", n)
			}
			mu.Lock()
			_ = open[0].Close() // o Redis sai
			mu.Unlock()
			time.Sleep(50 * time.Millisecond)
			seen("c")
			if n := conns(); n != 2 {
				t.Fatalf("conexões: %d", n)
			}
		})
	}
}
