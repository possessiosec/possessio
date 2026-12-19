// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Dono da sessão da aplicação (S-0070, spec/suite/app-session.md). O cookie de sessão da aplicação legada é opaco
// para o gate: sem esta regra, um cliente conforme que junta o cookie de outra pessoa ao próprio token e à própria
// prova é atendido pela aplicação como essa outra pessoa, em qualquer modo. Com os nomes declarados em
// appSessions, o primeiro usuário que apresenta o cookie com prova de posse fica dono dele; depois disso o cookie
// só passa junto da prova desse usuário (BK-AS01). A regra só recusa: nunca transforma recusa em permissão.

// AppSessions é o bloco appSessions da configuração; Cookies vazio = desligado.
type AppSessions struct {
	Cookies []string      // nomes como a aplicação os escreve
	TTL     time.Duration // prazo do vínculo, renovado a cada uso; não menor que a sessão da aplicação
	names   map[string]bool
}

// SessionOwners guarda o dono de cada sessão. Dependência fora do ar é erro (ErrUnavailable), nunca "sem dono".
type SessionOwners interface {
	// Owner devolve o dono e renova o prazo; "" = sem dono.
	Owner(key string, ttl time.Duration) (string, error)
	// Claim grava o dono se ainda não há um e devolve quem ficou.
	Claim(key, owner string, ttl time.Duration) (string, error)
}

const (
	defaultAppSessionTTL = 24 * time.Hour
	maxAppSessionTTL     = 30 * 24 * time.Hour
	// maxSessionReadings limita as consultas por pedido: cliente legítimo manda uma sessão de cada nome.
	maxSessionReadings = 8
)

func parseAppSessions(r *reader, root map[string]any) (AppSessions, error) {
	var a AppSessions
	m := r.obj(root, "appSessions", false)
	if r.err != nil || m == nil {
		return a, r.err
	}
	for k := range m {
		if k != "cookies" && k != "ttlSeconds" {
			return a, cerr("APP_SESSIONS", "chave desconhecida em appSessions: "+k)
		}
	}
	a.names, a.TTL = map[string]bool{}, defaultAppSessionTTL
	for _, v := range r.list(m, "cookies") {
		n, ok := v.(string)
		key := sessionName(n)
		if !ok || strings.Trim(key, "_") == "" || strings.ContainsAny(n, ";,= \t\r\n\"%") {
			return a, cerr("APP_SESSIONS", "nome de cookie inválido em appSessions.cookies")
		}
		if a.names[key] {
			return a, cerr("APP_SESSIONS", "nome de cookie repetido em appSessions.cookies: "+n)
		}
		a.names[key] = true
		a.Cookies = append(a.Cookies, n)
	}
	if r.err != nil {
		return a, r.err
	}
	if len(a.Cookies) == 0 || len(a.Cookies) > maxSessionReadings {
		return a, cerr("APP_SESSIONS", "appSessions.cookies precisa de 1 a 8 nomes")
	}
	if v, ok := r.num(m, "ttlSeconds"); ok {
		if v < 300 || v > int64(maxAppSessionTTL/time.Second) {
			return a, cerr("APP_SESSIONS", "appSessions.ttlSeconds fora de 300..2592000")
		}
		a.TTL = time.Duration(v) * time.Second
	}
	return a, r.err
}

// fullyUnescape desfaz o percent-encoding até não sobrar nenhum. Cada volta encurta o texto, então termina.
func fullyUnescape(s string) string {
	for {
		d := lenientUnescape(s)
		if d == s {
			return s
		}
		s = d
	}
}

// sessionName junta as grafias que algum backend lê como o mesmo nome: caixa, percent-encoding, e os caracteres
// que o PHP troca por "_".
func sessionName(n string) string {
	n = strings.ToLower(strings.Trim(fullyUnescape(n), " \t\r\n\v\f\x00\""))
	return strings.NewReplacer(".", "_", " ", "_", "[", "_", "+", "_").Replace(n)
}

// sessionValue junta as grafias que algum backend lê como o mesmo valor. Juntar demais só recusa a mais; juntar de
// menos deixaria o cookie roubado passar com outra grafia. Só letras e algarismos contam, sem caixa: aspas, espaço,
// "+", e o alfabeto base64 trocado ("-_" por "+/") não distinguem uma sessão da outra.
func sessionValue(name, v string) string {
	v, _, _ = strings.Cut(fullyUnescape(v), "\x00") // leitores em C param no NUL
	if name == "jsessionid" {
		v, _, _ = strings.Cut(v, ".") // o sufixo é o nó (Jetty, Tomcat em cluster), e o servidor o ignora
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + 'a' - 'A')
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c >= 0x80:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// readings acha no cabeçalho Cookie toda sessão declarada. ambiguous: o mesmo nome com valores diferentes, e cada
// backend escolhe um.
func (a *AppSessions) readings(lines []string) (keys []string, ambiguous bool) {
	seen := map[string]string{}
	add := func(part string) {
		name, value, _ := strings.Cut(part, "=")
		n := sessionName(name)
		if !a.names[n] {
			return
		}
		v := sessionValue(n, value)
		if old, ok := seen[n]; ok {
			ambiguous = ambiguous || old != v
			return
		}
		seen[n] = v
		if v != "" { // cookie vazio não é sessão nenhuma
			h := sha256.Sum256([]byte(n + "\n" + v))
			keys = append(keys, base64.RawURLEncoding.EncodeToString(h[:]))
		}
	}
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			add(part)
			// leitores antigos (RFC 2965) também separam por vírgula
			if p := strings.Split(part, ","); len(p) > 1 {
				for _, q := range p[1:] {
					add(q)
				}
			}
		}
	}
	return keys, ambiguous
}

// inTarget diz se o endereço traz uma sessão declarada, como parâmetro de caminho (";jsessionid=") ou de query:
// alguns backends leem a sessão dali, e ali o gate não a prende a ninguém.
func (a *AppSessions) inTarget(rawPath string) bool {
	for _, t := range []string{rawPath, fullyUnescape(rawPath)} {
		for _, part := range strings.FieldsFunc(t, func(c rune) bool { return c == ';' || c == '?' || c == '&' || c == '/' }) {
			if name, _, has := strings.Cut(part, "="); has && a.names[sessionName(name)] {
				return true
			}
		}
	}
	return false
}

// appSession aplica a regra do dono a uma decisão que repassaria o pedido.
func (g *Gate) appSession(e *eval, d Decision) Decision {
	a := &e.cfg.AppSessions
	if !d.Forward || len(a.names) == 0 {
		return d
	}
	if a.inTarget(e.req.RawPath) {
		return g.deny(e, "session.OUTSIDE_COOKIE", 401, nil)
	}
	keys, ambiguous := a.readings(e.req.Headers["cookie"])
	if ambiguous {
		return g.deny(e, "session.AMBIGUOUS", 401, nil)
	}
	if len(keys) == 0 {
		return d
	}
	// Primeiro todas as consultas, depois as gravações: um pedido recusado não vira dono de nada.
	proven := e.provenOwner()
	var foreign bool
	var unowned []string
	for _, k := range keys {
		owner, err := g.owners.Owner(k, a.TTL)
		if err != nil {
			return g.unavailable(e, "unavailable.SESSION_OWNERS")
		}
		if owner == "" {
			unowned = append(unowned, k)
		} else if owner != proven {
			foreign = true
		}
	}
	if foreign && proven == "" {
		return g.deny(e, "session.PROOF_REQUIRED", 401, www(e.cfg.wwwProof()))
	}
	if foreign {
		return g.deny(e, "session.OTHER_SUBJECT", 403, nil)
	}
	if proven == "" {
		return d // sem dono e sem prova: o modo relaxado da rota já decidiu
	}
	for _, k := range unowned {
		owner, err := g.owners.Claim(k, proven, a.TTL)
		if err != nil {
			return g.unavailable(e, "unavailable.SESSION_OWNERS")
		}
		if owner != proven { // outro pedido gravou antes
			return g.deny(e, "session.OTHER_SUBJECT", 403, nil)
		}
	}
	return d
}

// provenOwner é o usuário do pedido que cumpriu tudo o que a rota exige e provou posse da chave do token; "" se não
// provou. Só ele pode virar dono de uma sessão ou usar uma que já tem dono.
func (e *eval) provenOwner() string {
	s := e.sub()
	if s == nil || e.claims == nil || e.failure != "" || e.unavailable != "" || e.boundUnknown || e.proof == nil && !e.certChecked {
		return ""
	}
	h := sha256.Sum256([]byte(*s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// MemorySessionOwners guarda os donos num nó só (laboratório e testes).
type MemorySessionOwners struct {
	mu    sync.Mutex
	m     map[string]ownedSession
	clock server.Clock
}

type ownedSession struct {
	owner string
	until time.Time
}

// NewMemorySessionOwners cria o guarda em memória.
func NewMemorySessionOwners(clock server.Clock) *MemorySessionOwners {
	if clock == nil {
		clock = time.Now
	}
	return &MemorySessionOwners{m: map[string]ownedSession{}, clock: clock}
}

// Owner devolve o dono e renova o prazo.
func (s *MemorySessionOwners) Owner(key string, ttl time.Duration) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	v, ok := s.m[key]
	if !ok || !now.Before(v.until) {
		return "", nil
	}
	s.m[key] = ownedSession{v.owner, now.Add(ttl)}
	return v.owner, nil
}

// Claim grava o dono se ainda não há um.
func (s *MemorySessionOwners) Claim(key, owner string, ttl time.Duration) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	if v, ok := s.m[key]; ok && now.Before(v.until) {
		return v.owner, nil
	}
	if len(s.m) > 100_000 {
		for k, v := range s.m {
			if !now.Before(v.until) {
				delete(s.m, k)
			}
		}
	}
	s.m[key] = ownedSession{owner, now.Add(ttl)}
	return owner, nil
}

const sessionOwnerPrefix = "possessio:appsess:"

// ErrSessionACL é a recusa do Redis por ACL: o usuário do gate foi criado antes do dono da sessão. Vem junto de
// ErrUnavailable (o pedido é recusado), e a mensagem diz ao operador o que falta.
var ErrSessionACL = errors.New("o Redis recusou o comando do dono da sessão da aplicação (S-0070): o usuário possessio-gate precisa de ~possessio:appsess:* e +getex na ACL; rode o instalador de novo (start.sh atualiza a ACL que ele gravou) ou acrescente os dois na linha do possessio-gate e reinicie o Redis")

// SessionOwnersAtStart confere, na partida, o guarda do dono da sessão: com appSessions ligado, uma consulta (GETEX
// numa chave que não existe, nada gravado). ACL sem o dono da sessão impede a subida (stop, ErrSessionACL); guarda
// fora do ar só avisa (warn), e cada pedido com sessão é recusado até ele voltar.
func SessionOwnersAtStart(cfg *Config, owners SessionOwners) (stop, warn error) {
	if len(cfg.AppSessions.Cookies) == 0 {
		return nil, nil
	}
	if _, err := owners.Owner("acl-check", time.Second); errors.Is(err, ErrSessionACL) {
		return err, nil
	} else if err != nil {
		return nil, err
	}
	return nil, nil
}

// Owner lê o dono no Redis e renova o prazo (GETEX, Redis 6.2 ou mais novo).
func (r *RedisReplayCache) Owner(key string, ttl time.Duration) (string, error) {
	v, isNil, err := r.do("GETEX", sessionOwnerPrefix+key, "PX", strconv.FormatInt(ttl.Milliseconds(), 10))
	if err != nil {
		return "", err
	}
	if isNil {
		return "", nil
	}
	if v == "" {
		return "", fmt.Errorf("%w: dono de sessão vazio no Redis", ErrUnavailable)
	}
	return v, nil
}

// Claim grava o dono com SET NX; se outro pedido gravou antes, devolve quem ficou.
func (r *RedisReplayCache) Claim(key, owner string, ttl time.Duration) (string, error) {
	_, isNil, err := r.do("SET", sessionOwnerPrefix+key, owner, "NX", "PX", strconv.FormatInt(ttl.Milliseconds(), 10))
	if err != nil {
		return "", err
	}
	if !isNil {
		return owner, nil
	}
	got, err := r.Owner(key, ttl)
	if err == nil && got == "" { // venceu entre os dois comandos: não dá para saber de quem era
		err = fmt.Errorf("%w: dono de sessão venceu durante a gravação", ErrUnavailable)
	}
	return got, err
}

func (r *RedisReplayCache) do(args ...string) (string, bool, error) {
	c, err := r.take()
	if err != nil {
		return "", false, fmt.Errorf("%w: sessões: %v", ErrUnavailable, err)
	}
	v, isNil, err := c.command(args...)
	if err != nil && strings.Contains(err.Error(), "NOPERM") {
		_ = c.c.Close() // como nas outras recusas do Redis; a próxima consulta abre outra
		return "", false, fmt.Errorf("%w: %w: %v", ErrUnavailable, ErrSessionACL, err)
	}
	if err != nil {
		_ = c.c.Close() // a conexão já falhou; o erro que vale é o do comando
		return "", false, fmt.Errorf("%w: sessões: %v", ErrUnavailable, err)
	}
	r.release(c)
	return v, isNil, nil
}
