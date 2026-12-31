// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
)

// CanaryLength é o tamanho do token: 12 bytes de nonce e 12 de HMAC, em base64url.
const CanaryLength = 32

const maxLedger = 1_000_000

// CanaryMint emite canaries (BK-V23, D3FEND Decoy Session Token e Decoy User Credential). O gate reconhece um
// canary só com a chave de deception, sem estado; a atribuição à sessão vem do registro da zona. A chave não
// autentica nada real: vazada, só permite gerar canaries, que disparam alarme.
type CanaryMint struct {
	key    []byte
	mu     sync.Mutex
	ledger map[string]string
	order  []string
}

// NewCanaryMint exige chave de pelo menos 16 bytes.
func NewCanaryMint(key []byte) *CanaryMint {
	if len(key) < 16 {
		panic("zone: deception key must have at least 16 bytes")
	}
	return &CanaryMint{key: append([]byte(nil), key...), ledger: map[string]string{}}
}

func mac(key []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// Mint devolve o canary determinístico da sessão e do contexto (mesmo mundo na segunda visita, BK-V22).
func (c *CanaryMint) Mint(session, context string) string {
	nonce := mac(c.key, []byte("nonce\x00"+session+"\x00"+context))[:12]
	tag := mac(c.key, []byte("canary\x00"), nonce)[:12]
	token := base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), nonce...), tag...))
	c.remember(token[:16], session)
	return token
}

// remember registra a sessão que recebeu o valor, esquecendo o mais antigo quando o registro enche.
func (c *CanaryMint) remember(k, session string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.ledger[k]; !ok {
		c.order = append(c.order, k)
		if len(c.order) > maxLedger {
			delete(c.ledger, c.order[0])
			c.order = c.order[1:]
		}
	}
	c.ledger[k] = session
}

// IsCanary diz se o valor começa com um canary desta chave (o resto pode ser enchimento).
func (c *CanaryMint) IsCanary(value string) bool {
	if len(value) < CanaryLength {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value[:CanaryLength])
	if err != nil || len(raw) != 24 {
		return false
	}
	return hmac.Equal(raw[12:24], mac(c.key, []byte("canary\x00"), raw[:12])[:12])
}

var notToken = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// ContainsCanary diz se algum pedaço do cabeçalho (por exemplo, Authorization) é um canary.
func (c *CanaryMint) ContainsCanary(header string) bool {
	for _, piece := range notToken.Split(header, -1) {
		if c.IsCanary(piece) {
			return true
		}
	}
	return false
}

// Attribute devolve a sessão que recebeu o canary, ou "" se ele não foi emitido por esta zona.
func (c *CanaryMint) Attribute(value string) string {
	if !c.IsCanary(value) {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ledger[value[:16]]
}

// AgentDetector é a detecção passiva de agente de LLM (BK-V32): o texto longo menciona, em prosa, um caminho que
// não aparece em nenhum link estruturado. Só quem lê o texto o segue. É isca para observar, não instrução.
type AgentDetector struct{ key []byte }

// NewAgentDetector usa a chave de deception.
func NewAgentDetector(key []byte) *AgentDetector {
	return &AgentDetector{key: append([]byte(nil), key...)}
}

// ReaderOnlyPath é o caminho só para leitores da sessão.
func (d *AgentDetector) ReaderOnlyPath(session string) string {
	return "/v1/archive/" + hex.EncodeToString(mac(d.key, []byte("reader\x00"+session))[:6])
}

// IsReaderOnlyPath compara sem a query.
func (d *AgentDetector) IsReaderOnlyPath(session, path string) bool {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return hmac.Equal([]byte(d.ReaderOnlyPath(session)), []byte(path))
}
