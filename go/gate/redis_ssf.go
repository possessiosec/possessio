// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// RedisRevocationStore guarda as marcas do receptor SSF (S-0063) no mesmo Redis do cache de jti, para que um sinal
// entregue a uma instância do gate valha em todas (BK-RV12, ST-892). Cumpre ssf.Store. As escritas que guardam o
// mais novo rodam em EVAL, e o usuário da ACL precisa de +eval além de +get e +set.
type RedisRevocationStore struct{ R *RedisReplayCache }

const (
	luaCut   = `local c=redis.call('GET',KEYS[1]) if (not c) or tonumber(c)<tonumber(ARGV[1]) then redis.call('SET',KEYS[1],ARGV[1],'PX',ARGV[2]) return 1 end return 0`
	luaState = `local c=redis.call('GET',KEYS[1]) if c and tonumber(string.sub(c,3))>tonumber(ARGV[2]) then return 0 end redis.call('SET',KEYS[1],ARGV[1]..':'..ARGV[2]) return 1`
)

func (s *RedisRevocationStore) run(f func(c *redisConn) error) error {
	c, err := s.R.take()
	if err != nil {
		return fmt.Errorf("%w: revogação: %v", ErrUnavailable, err)
	}
	if err := f(c); err != nil {
		_ = c.c.Close() // a conexão já falhou; o erro que vale é o do comando
		return fmt.Errorf("%w: revogação: %v", ErrUnavailable, err)
	}
	s.R.release(c)
	return nil
}

func ms(d time.Duration) string {
	if d < time.Millisecond {
		d = time.Millisecond
	}
	return strconv.FormatInt(d.Milliseconds(), 10)
}

// SeenSET diz se o jti do SET já foi gravado.
func (s *RedisRevocationStore) SeenSET(jti string) (bool, error) {
	seen := false
	err := s.run(func(c *redisConn) error {
		_, isNil, err := c.command("GET", "possessio:ssf:jti:"+replayKey("ssf", jti))
		seen = !isNil
		return err
	})
	return seen, err
}

// FirstSET grava o jti do SET.
func (s *RedisRevocationStore) FirstSET(jti string, ttl time.Duration) (bool, error) {
	first := false
	err := s.run(func(c *redisConn) error {
		v, isNil, err := c.command("SET", "possessio:ssf:jti:"+replayKey("ssf", jti), "1", "NX", "PX", ms(ttl))
		first = !isNil && v == "OK"
		return err
	})
	return first, err
}

// Cut guarda o corte se for maior.
func (s *RedisRevocationStore) Cut(subject string, at int64, ttl time.Duration) error {
	return s.run(func(c *redisConn) error {
		_, _, err := c.command("EVAL", luaCut, "1", "possessio:ssf:cut:"+subject, strconv.FormatInt(at, 10), ms(ttl))
		return err
	})
}

// SetBlocked guarda o estado da conta se at for mais novo.
func (s *RedisRevocationStore) SetBlocked(subject string, blocked bool, at int64) error {
	v := "u"
	if blocked {
		v = "b"
	}
	return s.run(func(c *redisConn) error {
		_, _, err := c.command("EVAL", luaState, "1", "possessio:ssf:state:"+subject, v, strconv.FormatInt(at, 10))
		return err
	})
}

// RevokeSession marca a sessão.
func (s *RedisRevocationStore) RevokeSession(session string, ttl time.Duration) error {
	return s.run(func(c *redisConn) error {
		_, _, err := c.command("SET", "possessio:ssf:sid:"+session, "1", "PX", ms(ttl))
		return err
	})
}

// Marks lê corte, estado e sessão.
func (s *RedisRevocationStore) Marks(subject, session string) (int64, bool, bool, error) {
	var cut int64
	var blocked, srev bool
	err := s.run(func(c *redisConn) error {
		v, isNil, err := c.command("GET", "possessio:ssf:cut:"+subject)
		if err != nil {
			return err
		}
		if !isNil {
			if cut, err = strconv.ParseInt(v, 10, 64); err != nil {
				return err
			}
		}
		v, isNil, err = c.command("GET", "possessio:ssf:state:"+subject)
		if err != nil {
			return err
		}
		blocked = !isNil && strings.HasPrefix(v, "b:")
		if session == "" {
			return nil
		}
		_, isNil, err = c.command("GET", "possessio:ssf:sid:"+session)
		srev = !isNil
		return err
	})
	return cut, blocked, srev, err
}
