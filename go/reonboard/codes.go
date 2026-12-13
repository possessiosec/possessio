// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"
)

// Regras do código por e-mail (BK-O30).
const (
	CodeDigits   = 8
	CodeLifetime = 10 * time.Minute
	CodeMaxWrong = 5
)

// CodeResult é o resultado de Verify.
type CodeResult int

// Resultados.
const (
	CodeOK CodeResult = iota
	CodeWrong
	CodeExpired
	CodeUsed
	CodeEnded
	CodeMismatch
	CodeUnknown
)

func (r CodeResult) String() string {
	return [...]string{"ok", "wrong", "expired", "used", "ended", "mismatch", "unknown"}[r]
}

type codeRec struct {
	mac     []byte
	jkt     string
	expires time.Time
	wrong   int
	used    bool
	ended   bool
}

// Codes emite e confere códigos de 8 dígitos presos ao onboarding e à chave DBSC; guarda só o HMAC.
type Codes struct {
	key  []byte
	now  func() time.Time
	rand io.Reader
	mu   sync.Mutex
	m    map[string]*codeRec
}

// NewCodes cria o emissor. rand nil = crypto/rand.
func NewCodes(key []byte, now func() time.Time, r io.Reader) *Codes {
	if r == nil {
		r = rand.Reader
	}
	return &Codes{key: key, now: now, rand: r, m: map[string]*codeRec{}}
}

func (c *Codes) mac(onboarding, jkt, code string) []byte {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte("possessio-code/1\x00" + onboarding + "\x00" + jkt + "\x00" + code))
	return m.Sum(nil)
}

// Issue emite um código novo para o onboarding; as tentativas erradas anteriores continuam contando.
func (c *Codes) Issue(onboarding, jkt string) (string, error) {
	n, err := rand.Int(c.rand, big.NewInt(100_000_000))
	if err != nil {
		return "", err
	}
	code := fmt.Sprintf("%08d", n.Int64())
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.m[onboarding]
	rec := &codeRec{mac: c.mac(onboarding, jkt, code), jkt: jkt, expires: c.now().Add(CodeLifetime)}
	if prev != nil {
		if prev.ended {
			return "", errEnded
		}
		rec.wrong = prev.wrong
	}
	c.m[onboarding] = rec
	return code, nil
}

var errEnded = fmt.Errorf("reonboard: onboarding encerrado")

// Verify confere o código. A sexta tentativa errada (ou com outra chave DBSC) encerra o onboarding.
func (c *Codes) Verify(onboarding, jkt, code string) CodeResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.m[onboarding]
	switch {
	case rec == nil:
		return CodeUnknown
	case rec.ended:
		return CodeEnded
	case rec.used:
		return CodeUsed
	}
	if rec.wrong >= CodeMaxWrong {
		rec.ended = true
		return CodeEnded
	}
	if !c.now().Before(rec.expires) {
		return CodeExpired
	}
	if jkt != rec.jkt {
		rec.wrong++
		return CodeMismatch
	}
	if len(code) != CodeDigits || !hmac.Equal(c.mac(onboarding, jkt, code), rec.mac) {
		rec.wrong++
		return CodeWrong
	}
	rec.used = true
	return CodeOK
}

// End encerra o onboarding.
func (c *Codes) End(onboarding string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if rec := c.m[onboarding]; rec != nil {
		rec.ended = true
	}
}

// Purge apaga registros vencidos há mais de uma hora.
func (c *Codes) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	cut := c.now().Add(-time.Hour)
	for k, r := range c.m {
		if r.expires.Before(cut) {
			delete(c.m, k)
		}
	}
}

func (c *Codes) dump() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for k, r := range c.m {
		out = append(out, k+"="+base64.RawURLEncoding.EncodeToString(r.mac))
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// Window é um limite de N eventos por período.
type Window struct {
	N   int
	Per time.Duration
}

// Limiter conta eventos por chave em janelas deslizantes.
type Limiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

// NewLimiter cria o contador.
func NewLimiter() *Limiter { return &Limiter{m: map[string][]time.Time{}} }

// Take registra um evento se todas as janelas permitirem.
func (l *Limiter) Take(key string, now time.Time, ws ...Window) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	var longest time.Duration
	for _, w := range ws {
		longest = max(longest, w.Per)
	}
	ts := l.m[key]
	kept := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < longest {
			kept = append(kept, t)
		}
	}
	for _, w := range ws {
		n := 0
		for _, t := range kept {
			if now.Sub(t) < w.Per {
				n++
			}
		}
		if n >= w.N {
			l.m[key] = kept
			return false
		}
	}
	l.m[key] = append(kept, now)
	return true
}
