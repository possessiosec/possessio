// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package challenge é o desafio anti-robô do gate (S-0032, spec/suite/challenge.md, BK-CH).
//
// Por padrão é uma prova de trabalho nativa, sem terceiro, ligada só quando a postura é "sob ataque" (paranoia do
// possessio-l7). Turnstile ou reCAPTCHA v3 podem substituir o nativo; se o provedor cair, o desafio volta a ser o
// nativo, nunca some. Tudo é vinculado ao sujeito (thumbprint da chave DPoP ou endereço) e assinado com HMAC.
package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Cabeçalhos do protocolo (BK-CH10).
const (
	HeaderChallenge = "possessio-challenge"          // resposta: o que o cliente precisa resolver
	HeaderSolution  = "possessio-pow"                // pedido: <desafio>~<nonce>
	HeaderResponse  = "possessio-challenge-response" // pedido: token do provedor externo
	HeaderPass      = "possessio-pass"               // resposta e pedido: passe já conquistado
)

// Cabeçalhos de sinal (S-0033): o fingerprint TLS escrito pela borda e a nota do SDK web. Nunca chegam ao backend.
const (
	HeaderTLSFingerprint = "possessio-tls-fingerprint"
	HeaderBehavior       = "possessio-behavior"
)

// SignalHeaders são os cabeçalhos de sinal que o gate consome.
var SignalHeaders = []string{HeaderTLSFingerprint, HeaderBehavior}

// Headers são os cabeçalhos do desafio que o gate consome e nunca repassa ao backend.
var Headers = []string{HeaderSolution, HeaderResponse, HeaderPass, HeaderPassCookie}

const (
	maxHeader    = 4096
	maxNonce     = 32
	payloadLen   = 1 + 16 + 8 + 1 + 1 + 32
	passLen      = 1 + 8 + 1 + 1 + 32
	labelPoW     = "possessio-challenge/v1"
	labelPass    = "possessio-pass/v1"
	replayNative = "possessio-challenge"
	replayExt    = "possessio-challenge-ext"
)

// Replay é o cache de uso único (o mesmo do jti do DPoP).
type Replay interface {
	FirstSeen(a, b string, ttl time.Duration) (bool, error)
}

// Posture diz se a implantação está sob ataque (paranoia).
type Posture interface{ UnderAttack() bool }

// StaticPosture é a postura fixa da configuração.
type StaticPosture bool

// UnderAttack implementa Posture.
func (p StaticPosture) UnderAttack() bool { return bool(p) }

// MutablePosture muda em tempo de execução (testes e embutidores).
type MutablePosture struct{ v atomic.Bool }

// UnderAttack implementa Posture.
func (p *MutablePosture) UnderAttack() bool { return p.v.Load() }

// Set muda a postura.
func (p *MutablePosture) Set(v bool) { p.v.Store(v) }

// RuntimeLayer lê a postura da camada de runtime do possessio-l7 (BK-L7-22): <Root>/current/envoy/possessio/l7/paranoia,
// "0" normal e "100" paranoia. Ausente, ilegível ou qualquer outro valor conta como sob ataque: a dúvida só aperta.
type RuntimeLayer struct {
	Root  string
	Clock func() time.Time

	mu     sync.Mutex
	at     time.Time
	attack bool
}

// UnderAttack implementa Posture; relê no máximo uma vez por segundo.
func (p *RuntimeLayer) UnderAttack() bool {
	now := p.Clock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.at.IsZero() && now.Sub(p.at) < time.Second && now.After(p.at) {
		return p.attack
	}
	p.at = now
	p.attack = true
	f, err := os.Open(filepath.Clean(filepath.Join(p.Root, "current", "envoy", "possessio", "l7", "paranoia"))) // raiz da configuração do operador, nunca do pedido
	if err != nil {
		return true
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, 16)
	n, _ := f.Read(b)
	if strings.TrimSpace(string(b[:n])) == "0" {
		p.attack = false
	}
	return p.attack
}

// Request é o que o gate sabe do pedido.
type Request struct {
	Subject  string              // "jkt:<thumbprint>" ou "ip:<endereço>"
	Headers  map[string][]string // nomes em minúsculas
	RemoteIP string              // só vai ao provedor externo com sendRemoteIp
	Exempt   bool                // o pedido já provou posse de aparelho cadastrado
	Risk     Risk                // pontuação do pedido (S-0033)
	// Navigation marca a navegação de navegador sem SDK (Navigation): o desafio vai como página HTML nativa
	// e o passe também vale do cookie ChallengeCookie (BK-CH50..CH54).
	Navigation bool
}

// Outcome é o veredito do desafio.
type Outcome struct {
	Pass            bool
	Reason          string
	ResponseHeaders map[string]string
	Body            string
	Cookies         []string // Set-Cookie ao cliente: o passe em cookie, só quando a página do desafio pede (BK-CH52)
}

// Options são as dependências do motor.
type Options struct {
	Key         []byte   // HMAC, ao menos 32 bytes, a mesma em todas as instâncias
	Previous    [][]byte // chaves anteriores, só verificam (rotação)
	Clock       func() time.Time
	Replay      Replay
	Posture     Posture
	Secret      string // segredo do provedor externo, nunca no arquivo de configuração
	Endpoint    string // URL do siteverify; vazio usa a do provedor
	HTTPTimeout time.Duration
}

// Engine decide o desafio. Seguro para uso concorrente.
type Engine struct {
	cfg  Config
	keys [][]byte
	o    Options
	ext  *external
}

// New monta o motor.
func New(cfg Config, o Options) (*Engine, error) {
	if len(o.Key) < 32 || o.Clock == nil || o.Replay == nil || o.Posture == nil {
		return nil, errors.New("challenge: chave de 32 bytes, relógio, cache de repetição e postura são obrigatórios")
	}
	for _, k := range o.Previous {
		if len(k) < 32 {
			return nil, errors.New("challenge: chave anterior curta")
		}
	}
	e := &Engine{cfg: cfg, keys: append([][]byte{o.Key}, o.Previous...), o: o}
	if cfg.Provider != "native" {
		if o.Secret == "" {
			return nil, errors.New("challenge: provedor externo sem segredo")
		}
		e.ext = newExternal(cfg, o)
	}
	return e, nil
}

func (e *Engine) bits(attack bool) int {
	if attack {
		return e.cfg.UnderAttackBits
	}
	return e.cfg.DifficultyBits
}

// need é a dificuldade do desafio para a postura e o risco do pedido (BK-RS20).
func (e *Engine) need(attack bool, extra int) int {
	return min(26, e.bits(attack)+max(0, extra))
}

// floor é o mínimo aceito numa solução ou num passe: a dificuldade pedida agora com folga de 2 bits, para que a
// nota oscilar entre emitir e resolver não vire laço; nunca abaixo da dificuldade da postura (BK-RS21).
func (e *Engine) floor(attack bool, extra int) int {
	return max(e.bits(attack), e.need(attack, extra)-2)
}

// Evaluate decide se o pedido passa ou recebe um desafio (BK-CH20..CH29, BK-RS20..RS22).
func (e *Engine) Evaluate(r Request) Outcome {
	attack := e.o.Posture.UnderAttack()
	if e.cfg.When == "under-attack" && !attack && !r.Risk.Enforce || r.Exempt {
		return Outcome{Pass: true}
	}
	extra := 0
	if r.Risk.Enforce {
		extra = r.Risk.ExtraBits
	}
	for _, h := range Headers {
		if len(r.Headers[h]) > 1 {
			return e.challenge(r, attack, extra, "challenge.MULTIPLE")
		}
	}
	one := func(h string) string {
		if v := r.Headers[h]; len(v) == 1 {
			return v[0]
		}
		return ""
	}
	if p := one(HeaderPass); p != "" && e.validPass(p, r.Subject, attack, e.floor(attack, extra)) {
		return Outcome{Pass: true}
	}
	// O passe do cookie ignora só os pontos de ritmo: depois da navegação o navegador busca CSS, imagens e scripts em
	// rajada e o ritmo recusaria os subrecursos da página que acabou de pagar (BK-CH51). Lista de endereço, impressão
	// TLS e os demais sinais sobem o piso como no passe do cabeçalho; a enxurrada segue no balde por endereço do
	// possessio-l7, antes do gate.
	extraCookie := 0
	if r.Risk.Enforce {
		extraCookie = r.Risk.ExtraBitsNoRhythm
	}
	if p := cookiePass(r.Headers); p != "" && e.validPass(p, r.Subject, attack, e.floor(attack, extraCookie)) {
		return Outcome{Pass: true}
	}
	if s := one(HeaderSolution); s != "" {
		paid, reason := e.verifyNative(s, r.Subject, e.floor(attack, extra))
		if reason != "" {
			return e.challenge(r, attack, extra, reason)
		}
		o := e.granted(r.Subject, attack, paid)
		if one(HeaderPassCookie) == "1" {
			ttl := e.cfg.PassTTL
			if attack {
				ttl = e.cfg.UnderAttackPassTTL
			}
			o.Cookies = []string{passCookie(o.ResponseHeaders[HeaderPass], ttl)}
		}
		return o
	}
	if t := one(HeaderResponse); t != "" && e.ext != nil {
		if reason := e.ext.verify(t, r.RemoteIP, attack); reason != "" {
			return e.challenge(r, attack, extra, reason)
		}
		// O provedor externo não mede trabalho: o passe vale a dificuldade da postura, sem o acréscimo do risco.
		return e.granted(r.Subject, attack, e.bits(attack))
	}
	return e.challenge(r, attack, extra, "challenge.REQUIRED")
}

func (e *Engine) granted(subject string, attack bool, paid int) Outcome {
	return Outcome{Pass: true, ResponseHeaders: map[string]string{HeaderPass: e.issuePass(subject, attack, paid)}}
}

func (e *Engine) challenge(r Request, attack bool, extra int, reason string) Outcome {
	// A navegação sem SDK recebe a página que resolve a prova nativa no navegador; a solução nativa vale sempre,
	// com ou sem provedor externo (BK-CH44, BK-CH54).
	if r.Navigation {
		o := e.issueNativeAt(r.Subject, attack, extra, reason)
		tok := strings.TrimPrefix(o.ResponseHeaders[HeaderChallenge], "pow ")
		body, h := browserPage(tok, e.need(attack, extra))
		h[HeaderChallenge] = o.ResponseHeaders[HeaderChallenge]
		o.Body, o.ResponseHeaders = body, h
		return o
	}
	// Risco acima do limiar pede trabalho: com provedor externo também vai a prova de trabalho, com mais bits.
	if e.ext == nil || reason == "challenge.PROVIDER_UNAVAILABLE" || extra > 0 {
		return e.issueNativeAt(r.Subject, attack, extra, reason)
	}
	return Outcome{Reason: reason, ResponseHeaders: map[string]string{HeaderChallenge: e.ext.header()},
		Body: `{"error":"challenge_required","reason":"` + reason + `","provider":"` + e.cfg.Provider + `"}`}
}

func (e *Engine) issueNative(subject, reason string) Outcome {
	return e.issueNativeAt(subject, e.o.Posture.UnderAttack(), 0, reason)
}

func (e *Engine) issueNativeAt(subject string, attack bool, extra int, reason string) Outcome {
	p := make([]byte, payloadLen)
	p[0] = 1
	_, _ = rand.Read(p[1:17])
	putUnix(p[17:25], e.o.Clock().Add(e.cfg.ChallengeTTL).Unix())
	b := e.need(attack, extra)
	p[25] = bitsByte(b)
	if attack {
		p[26] = 1
	}
	h := sha256.Sum256([]byte(subject))
	copy(p[27:], h[:])
	tok := "v1." + b64(p) + "." + b64(e.mac(labelPoW, p, e.keys[0]))
	return Outcome{Reason: reason, ResponseHeaders: map[string]string{HeaderChallenge: "pow " + tok},
		Body: `{"error":"challenge_required","reason":"` + reason + `","algorithm":"sha256-leading-zero-bits","difficulty":` +
			strconv.Itoa(b) + `}`}
}

func (e *Engine) mac(label string, p, key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write(p)
	return m.Sum(nil)
}

func (e *Engine) signed(label, tok, prefix string, n int) ([]byte, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] != prefix {
		return nil, false
	}
	p, err1 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err2 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(p) != n || len(sig) != sha256.Size {
		return nil, false
	}
	ok := false
	for _, k := range e.keys {
		if hmac.Equal(sig, e.mac(label, p, k)) {
			ok = true
		}
	}
	return p, ok && p[0] == 1
}

func validNonce(n string) bool {
	if n == "" || len(n) > maxNonce {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (e *Engine) verifyNative(sol, subject string, floor int) (int, string) {
	if len(sol) > maxHeader {
		return 0, "challenge.INVALID"
	}
	tok, nonce, ok := strings.Cut(sol, "~")
	if !ok || !validNonce(nonce) {
		return 0, "challenge.INVALID"
	}
	p, ok := e.signed(labelPoW, tok, "v1", payloadLen)
	if !ok {
		return 0, "challenge.INVALID"
	}
	h := sha256.Sum256([]byte(subject))
	if subtle.ConstantTimeCompare(h[:], p[27:]) != 1 {
		return 0, "challenge.INVALID"
	}
	if e.o.Clock().Unix() >= unixOf(p[17:25]) {
		return 0, "challenge.EXPIRED"
	}
	b := int(p[25])
	if b < floor {
		return 0, "challenge.WEAK"
	}
	if leadingZeroBits(sha256.Sum256([]byte(tok+"~"+nonce))) < b {
		return 0, "challenge.INVALID"
	}
	fresh, err := e.o.Replay.FirstSeen(replayNative, b64(p[1:17]), e.cfg.ChallengeTTL)
	if err != nil {
		return 0, "challenge.UNAVAILABLE"
	}
	if !fresh {
		return 0, "challenge.REPLAY"
	}
	return b, ""
}

func (e *Engine) issuePass(subject string, attack bool, paid int) string {
	p := make([]byte, passLen)
	p[0] = 1
	ttl := e.cfg.PassTTL
	if attack {
		ttl = e.cfg.UnderAttackPassTTL
		p[9] = 1
	}
	putUnix(p[1:9], e.o.Clock().Add(ttl).Unix())
	p[10] = bitsByte(paid)
	h := sha256.Sum256([]byte(subject))
	copy(p[11:], h[:])
	return "p1." + b64(p) + "." + b64(e.mac(labelPass, p, e.keys[0]))
}

func (e *Engine) validPass(tok, subject string, attack bool, floor int) bool {
	if len(tok) > maxHeader {
		return false
	}
	p, ok := e.signed(labelPass, tok, "p1", passLen)
	if !ok {
		return false
	}
	h := sha256.Sum256([]byte(subject))
	return subtle.ConstantTimeCompare(h[:], p[11:]) == 1 && e.o.Clock().Unix() < unixOf(p[1:9]) && (!attack || p[9] == 1) &&
		int(p[10]) >= floor
}

// bitsByte grava uma dificuldade em um byte; need e a configuração já limitam a 12..26 (BK-CH30, BK-RS20), e um
// valor fora de 0..255 vira 255, que nenhum cliente resolve e nenhum passe alcança por engano.
func bitsByte(b int) byte {
	if b < 0 || b > math.MaxUint8 {
		return math.MaxUint8
	}
	return byte(b)
}

// putUnix grava um instante Unix em 8 bytes big endian; antes de 1970 grava 0, que já está vencido.
func putUnix(b []byte, t int64) {
	var u uint64
	if t > 0 {
		u = uint64(t)
	}
	binary.BigEndian.PutUint64(b, u)
}

// unixOf lê o instante de putUnix; um valor acima de math.MaxInt64 não sai de putUnix e conta como vencido (0).
func unixOf(b []byte) int64 {
	u := binary.BigEndian.Uint64(b)
	if u > math.MaxInt64 {
		return 0
	}
	return int64(u)
}

// Solve é o resolvedor de referência: o mesmo algoritmo que os SDKs implementam (BK-CH12).
func Solve(tok string, maxTries int) (string, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", errors.New("challenge: desafio malformado")
	}
	p, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(p) != payloadLen {
		return "", errors.New("challenge: desafio malformado")
	}
	b := int(p[25])
	for i := 0; i < maxTries; i++ {
		n := strconv.FormatInt(int64(i), 36)
		if leadingZeroBits(sha256.Sum256([]byte(tok+"~"+n))) >= b {
			return n, nil
		}
	}
	return "", errors.New("challenge: tentativas esgotadas")
}

func leadingZeroBits(d [32]byte) int {
	n := 0
	for _, c := range d {
		if c == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(c)
	}
	return n
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func itoa(i int) string { return strconv.Itoa(i) }

type anyPosture []Posture

func (a anyPosture) UnderAttack() bool {
	for _, p := range a {
		if p.UnderAttack() {
			return true
		}
	}
	return false
}

// PostureFor monta a postura da configuração: a fixa e, se houver, a camada de runtime; basta uma em paranoia.
func PostureFor(c Config, clock func() time.Time) Posture {
	ps := anyPosture{StaticPosture(c.StaticAttack)}
	if c.PostureRoot != "" {
		ps = append(ps, &RuntimeLayer{Root: c.PostureRoot, Clock: clock})
	}
	return ps
}
