// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ContextClaims é o conteúdo do Possessio-Context além de iss, iat, exp e jti (BK-X10, BK-X15).
type ContextClaims struct {
	Aud      string
	Sub      *string
	DeviceID *string
	JKT      *string
	X5tS256  *string
	ACR      *string
	AMR      []string
	Mode     string
	HTM      string
	HTU      string
	RID      string
	// ChecksFailed: o pedido foi repassado com alguma checagem recusada ou sem resposta (monitor, off). O que
	// a asserção traz nesse caso (jkt, sub) é o que o cliente apresentou, não o que o gate conferiu (BK-X10).
	ChecksFailed bool
	// BH é o SHA-256 em base64url do corpo que o gate viu inteiro (BK-RY10); falta quando o corpo não chegou
	// inteiro ao gate. HQ é o SHA-256 em base64url da query crua, sem o "?" (BK-RY11), que o htu não cobre.
	// O possessio-relay os confere contra o pedido que chega à aplicação.
	BH *string
	HQ *string
}

// BindingDigest é o bh e o hq do Possessio-Context: SHA-256 em base64url sem padding (BK-RY10, BK-RY11).
func BindingDigest(b []byte) string {
	h := sha256.Sum256(b)
	return b64(h[:])
}

// DigestSigner assina um digest SHA-256 fora do processo (KMS, HSM; BK-H40) e devolve r||s de 64 bytes.
// go/keys tem as implementações (arquivo, AWS KMS, Vault Transit).
type DigestSigner interface {
	Public() *ecdsa.PublicKey
	SignDigest(ctx context.Context, digest []byte) ([]byte, error)
}

// AssertionKey assina o Possessio-Context: com Signer (KMS ou HSM em produção) ou com Priv local (laboratório e
// testes). Signer tem precedência.
type AssertionKey struct {
	Kid    string
	Priv   *ecdsa.PrivateKey
	Signer DigestSigner
}

// signTimeout limita a ida ao KMS: sem resposta, a requisição falha fechada.
const signTimeout = 2 * time.Second

func (k AssertionKey) public() *ecdsa.PublicKey {
	if k.Signer != nil {
		return k.Signer.Public()
	}
	return &k.Priv.PublicKey
}

// ContextSigner é ContextAssertionSigner: JWS ES256, typ possessio-context+jwt, vida ≤ 30 s, jti de 128 bits.
type ContextSigner struct {
	Key      AssertionKey
	Issuer   string
	Lifetime time.Duration
	Clock    Clock
}

// Quote é a string JSON com escape de aspas, barra invertida e controles.
func Quote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func pair(k, v string) string { return Quote(k) + ":" + Quote(v) }

// Sign monta e assina a asserção.
func (s *ContextSigner) Sign(c ContextClaims) (string, error) {
	iat := s.Clock().Unix()
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	m := make([]string, 0, 16)
	m = append(m, pair("iss", s.Issuer), pair("aud", c.Aud), `"iat":`+strconv.FormatInt(iat, 10),
		`"exp":`+strconv.FormatInt(iat+int64(s.Lifetime/time.Second), 10), pair("jti", b64(jti)))
	if c.Sub != nil {
		m = append(m, pair("sub", *c.Sub))
	}
	if c.DeviceID != nil {
		m = append(m, pair("device_id", *c.DeviceID))
	}
	if c.JKT != nil {
		m = append(m, pair("jkt", *c.JKT))
	}
	if c.X5tS256 != nil {
		m = append(m, pair("x5t#S256", *c.X5tS256))
	}
	if c.ACR != nil {
		m = append(m, pair("acr", *c.ACR))
	}
	if len(c.AMR) > 0 {
		a := make([]string, len(c.AMR))
		for i, v := range c.AMR {
			a[i] = Quote(v)
		}
		m = append(m, `"amr":[`+strings.Join(a, ",")+`]`)
	}
	if c.BH != nil {
		m = append(m, pair("bh", *c.BH))
	}
	if c.HQ != nil {
		m = append(m, pair("hq", *c.HQ))
	}
	checks := "passed"
	if c.ChecksFailed {
		checks = "failed"
	}
	m = append(m, pair("mode", c.Mode), pair("checks", checks), pair("htm", c.HTM), pair("htu", c.HTU), pair("rid", c.RID))
	header := `{"alg":"ES256","typ":"possessio-context+jwt","kid":` + Quote(s.Key.Kid) + `}`
	input := b64([]byte(header)) + "." + b64([]byte("{"+strings.Join(m, ",")+"}"))
	h := sha256.Sum256([]byte(input))
	if s.Key.Signer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
		defer cancel()
		sig, err := s.Key.Signer.SignDigest(ctx, h[:])
		if err != nil {
			return "", err
		}
		if len(sig) != 64 {
			return "", fmt.Errorf("assinatura com %d bytes", len(sig))
		}
		return input + "." + b64(sig), nil
	}
	r, sv, err := ecdsa.Sign(rand.Reader, s.Key.Priv, h[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])
	return input + "." + b64(sig), nil
}

// PublicJWKS é o JWKS público da chave da asserção.
func (k AssertionKey) PublicJWKS() string {
	pt, err := k.public().Bytes() // 0x04 || X || Y, sem os campos X/Y deprecados; a pública vem do Signer (arquivo, KMS ou Vault)
	if err != nil || len(pt) != 65 {
		panic("possessio: chave da asserção não é P-256")
	}
	x, y := pt[1:33], pt[33:]
	return `{"keys":[{"kty":"EC","crv":"P-256","kid":` + Quote(k.Kid) + `,"use":"sig","alg":"ES256","x":"` + b64(x) + `","y":"` + b64(y) + `"}]}`
}
