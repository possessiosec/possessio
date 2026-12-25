// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// RedisReplayCache é o cache de jti compartilhado (BK-E44): SET k 1 NX PX ttl, cliente RESP2 mínimo sem
// dependências, conexões reaproveitadas e timeouts curtos. Redis fora do ar é ErrUnavailable, nunca "primeira vez".
type RedisReplayCache struct {
	Addr, Password string
	Username       string      // usuário da ACL (AUTH usuário senha); vazio = AUTH senha
	TLS            *tls.Config // rediss://; nil = texto claro (só laboratório)
	Timeout        time.Duration
	idle           chan *redisConn
}

type redisConn struct {
	c   net.Conn
	r   *bufio.Reader
	tcp net.Conn // a de baixo: em TLS, c não deixa espiar o socket
}

// NewRedisReplayCache com até maxConns conexões ociosas.
func NewRedisReplayCache(addr, password string, maxConns int) *RedisReplayCache {
	return &RedisReplayCache{Addr: addr, Password: password, Timeout: 80 * time.Millisecond, idle: make(chan *redisConn, maxConns)}
}

func replayKey(jkt, jti string) string {
	h := sha256.Sum256([]byte(jkt + "\n" + jti))
	return "possessio:jti:" + base64.RawURLEncoding.EncodeToString(h[:])
}

// FirstSeen grava o par; false se já existia.
func (r *RedisReplayCache) FirstSeen(jkt, jti string, ttl time.Duration) (bool, error) {
	ms := ttl.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	c, err := r.take()
	if err != nil {
		return false, fmt.Errorf("%w: replay: %v", ErrUnavailable, err)
	}
	v, isNil, err := c.command("SET", replayKey(jkt, jti), "1", "NX", "PX", strconv.FormatInt(ms, 10))
	if err != nil {
		_ = c.c.Close() // a conexão já falhou; o erro que vale é o do comando
		return false, fmt.Errorf("%w: replay: %v", ErrUnavailable, err)
	}
	r.release(c)
	if isNil {
		return false, nil
	}
	if v == "OK" {
		return true, nil
	}
	return false, fmt.Errorf("%w: resposta inesperada do Redis", ErrUnavailable)
}

func (r *RedisReplayCache) take() (*redisConn, error) {
	for {
		select {
		case c := <-r.idle:
			// Um Redis trocado ou reiniciado fecha as ociosas: usar uma delas recusaria um pedido bom (BK-E44).
			if err := c.c.SetDeadline(time.Now().Add(r.Timeout)); err == nil && alive(c.tcp) {
				return c, nil
			}
			_ = c.c.Close() // conexão ociosa que não aceita prazo ou já fechada: descarta e tenta outra
			continue
		default:
		}
		break
	}
	tcp, err := r.dial()
	if err != nil {
		return nil, err
	}
	_ = tcp.SetNoDelay(true)
	var nc net.Conn = tcp
	if r.TLS != nil {
		tc := tls.Client(nc, r.TLS)
		if err := tc.SetDeadline(time.Now().Add(r.Timeout)); err != nil { // sem prazo, o handshake pode travar
			_ = nc.Close()
			return nil, err
		}
		if err := tc.Handshake(); err != nil {
			_ = nc.Close()
			return nil, err
		}
		nc = tc
	}
	c := &redisConn{nc, bufio.NewReader(nc), tcp}
	if err := nc.SetDeadline(time.Now().Add(r.Timeout)); err != nil {
		_ = nc.Close()
		return nil, err
	}
	if r.Password != "" {
		args := []string{"AUTH", r.Password}
		if r.Username != "" {
			args = []string{"AUTH", r.Username, r.Password}
		}
		v, _, err := c.command(args...)
		if err != nil || v != "OK" {
			_ = nc.Close()
			return nil, fmt.Errorf("AUTH recusado: %v", err)
		}
	}
	return c, nil
}

// dial abre a conexão TCP com o Redis: host:porta de r.Addr, nome resolvido a cada conexão nova (o IP do
// contêiner pode mudar) e conexão aberta por endereço IP e porta, tentando cada IP em ordem, tudo dentro de r.Timeout.
func (r *RedisReplayCache) dial() (*net.TCPConn, error) {
	host, portText, err := net.SplitHostPort(r.Addr)
	if err != nil {
		return nil, fmt.Errorf("endereço do Redis: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || port > math.MaxUint16 {
		return nil, fmt.Errorf("porta do Redis inválida: %q", portText)
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	last := errors.New("nenhum endereço resolvido para o Redis")
	for _, ip := range ips {
		c, err := d.DialTCP(ctx, "tcp", netip.AddrPort{}, netip.AddrPortFrom(ip.Unmap(), uint16(port)))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

func (r *RedisReplayCache) release(c *redisConn) {
	select {
	case r.idle <- c:
	default:
		_ = c.c.Close() // pool cheio: a conexão sobra
	}
}

func (c *redisConn) command(args ...string) (string, bool, error) {
	b := make([]byte, 0, 128)
	b = append(b, '*')
	b = strconv.AppendInt(b, int64(len(args)), 10)
	b = append(b, '\r', '\n')
	for _, a := range args {
		b = append(b, '$')
		b = strconv.AppendInt(b, int64(len(a)), 10)
		b = append(b, '\r', '\n')
		b = append(b, a...)
		b = append(b, '\r', '\n')
	}
	if _, err := c.c.Write(b); err != nil {
		return "", false, err
	}
	line, err := c.r.ReadString('\n')
	if err != nil {
		return "", false, err
	}
	if len(line) < 3 || line[len(line)-2] != '\r' || len(line) > 512 {
		return "", false, errors.New("RESP malformado")
	}
	body := line[1 : len(line)-2]
	switch line[0] {
	case '+', ':':
		return body, false, nil
	case '-':
		return "", false, errors.New("erro do Redis: " + body)
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil {
			return "", false, err
		}
		if n < 0 {
			return "", true, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(c.r, buf); err != nil {
			return "", false, err
		}
		return string(buf[:n]), false, nil
	}
	return "", false, errors.New("resposta RESP desconhecida")
}
