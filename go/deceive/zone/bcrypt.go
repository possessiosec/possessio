// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"crypto/hmac"
	"encoding/base64"
	"net/url"
	"regexp"
)

// Hash bcrypt falso e rastreável (BK-TRAP27). O formato é o de verdade: "$2b$12$", 22 caracteres de sal (16 bytes) e
// 31 de resumo (23 bytes), no alfabeto do bcrypt. O sal faz o papel do nonce do canary e o resumo é o HMAC dele: quem
// tem a chave de deception reconhece o hash sem estado, e o registro da zona diz a sessão. Nenhuma senha o gera.

const (
	bcryptPrefix = "$2b$12$"
	bcryptSalt   = 16
	bcryptDigest = 23
	bcryptChars  = 22 + 31
)

var (
	bcrypt64  = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding).Strict()
	bcryptRun = regexp.MustCompile(`[./A-Za-z0-9]{53,512}`)
)

// MintBcrypt devolve o hash determinístico da sessão e do contexto.
func (c *CanaryMint) MintBcrypt(session, context string) string {
	salt := mac(c.key, []byte("bcrypt-salt\x00"+session+"\x00"+context))[:bcryptSalt]
	s := bcrypt64.EncodeToString(salt)
	c.remember(s, session)
	return bcryptPrefix + s + bcrypt64.EncodeToString(c.bcryptTag(salt))
}

func (c *CanaryMint) bcryptTag(salt []byte) []byte {
	return mac(c.key, []byte("bcrypt-digest\x00"), salt)[:bcryptDigest]
}

// FindBcrypt procura em v (também com a codificação de URL desfeita) um hash emitido com esta chave. A sessão é "" se
// a chave é a mesma, mas o registro não conhece o hash.
func (c *CanaryMint) FindBcrypt(v string) (session string, found bool) {
	vs := []string{v}
	if u, err := url.QueryUnescape(v); err == nil && u != v {
		vs = append(vs, u)
	}
	for _, v := range vs {
		for _, run := range bcryptRun.FindAllString(v, -1) {
			for off := 0; off <= 8 && off+bcryptChars <= len(run); off++ {
				s, d := run[off:off+22], run[off+22:off+bcryptChars]
				salt, err1 := bcrypt64.DecodeString(s)
				digest, err2 := bcrypt64.DecodeString(d)
				if err1 != nil || err2 != nil || !hmac.Equal(digest, c.bcryptTag(salt)) {
					continue
				}
				c.mu.Lock()
				defer c.mu.Unlock()
				return c.ledger[s], true
			}
		}
	}
	return "", false
}
