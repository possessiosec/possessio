// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package dbsc é o possessio-dbsc (BK-D1..D9): termina o DBSC no servidor
// com oferta de registro, registro, refresh, cookie curto vinculado, autorização e revogação. Não faz HTTP: quem
// chama lê e escreve os cabeçalhos com os nomes de Wire* (não verificados, BK-D7). A chave DBSC prova que a sessão
// continua no computador que fez login, não quem é o usuário (BK-D8).
package dbsc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// Algorithm é o algoritmo da chave do navegador (BK-D6): ES256 ou RS256 com RSA de pelo menos 2048 bits. É o
// único lugar do Possessio que aceita RS256 para chave de cliente.
type Algorithm string

const (
	ES256 Algorithm = "ES256"
	RS256 Algorithm = "RS256"
)

// Algorithms oferecidos, em ordem de preferência.
var Algorithms = []Algorithm{ES256, RS256}

// Reason é o motivo de recusa; use em métricas.
type Reason string

const (
	Malformed      Reason = "MALFORMED"
	AlgorithmR     Reason = "ALGORITHM"
	Typ            Reason = "TYP"
	Key            Reason = "KEY"
	Signature      Reason = "SIGNATURE"
	Iat            Reason = "IAT"
	Challenge      Reason = "CHALLENGE"
	UnknownSession Reason = "UNKNOWN_SESSION"
	Revoked        Reason = "REVOKED"
	Expired        Reason = "EXPIRED"
	// AlreadyBound: o cookie da aplicação já tem sessão DBSC ativa; o primeiro vínculo vale (ST-16, ST-492).
	AlreadyBound Reason = "ALREADY_BOUND"
)

// Error é o registro ou refresh recusado; a mensagem traz só o motivo, nunca o JWT nem o challenge.
type Error struct{ Reason Reason }

func (e *Error) Error() string { return "DBSC recusado: " + strings.ToLower(string(e.Reason)) }

func fail(r Reason) error { return &Error{r} }

// KeyAssurance diz onde o navegador guarda a chave (BK-D9); Unknown conta como Software.
type KeyAssurance string

const (
	Hardware KeyAssurance = "HARDWARE"
	Software KeyAssurance = "SOFTWARE"
	Unknown  KeyAssurance = "UNKNOWN"
)

// LowerThan compara a garantia.
func (k KeyAssurance) LowerThan(o KeyAssurance) bool { return k.rank() < o.rank() }

func (k KeyAssurance) rank() int {
	if k == Hardware {
		return 1
	}
	return 0
}

// RevocationReason são os eventos que revogam uma sessão (BK-D5).
type RevocationReason string

const (
	Logout         RevocationReason = "LOGOUT"
	PasswordChange RevocationReason = "PASSWORD_CHANGE"
	DeviceRevoked  RevocationReason = "DEVICE_REVOKED"
	SessionExpired RevocationReason = "SESSION_EXPIRED"
)

// Session é a sessão vinculada: thumbprint RFC 7638 e JWK público da chave registrada, e o hash do cookie de
// sessão longo (LinkedRef), nunca o cookie.
type Session struct {
	ID, Subject, JKT     string
	PublicJWK            map[string]any
	Algorithm            Algorithm
	Assurance            KeyAssurance
	LinkedRef            string
	CreatedAt, ExpiresAt time.Time
}

// BoundCookie é o cookie curto (BK-D3): __Host-, Secure, HttpOnly, Path=/, sem Domain, SameSite Lax ou Strict.
type BoundCookie struct {
	Name, Value   string
	ExpiresAt     time.Time
	MaxAgeSeconds int64
	SameSite      string
}

// SetCookieHeader é o valor do Set-Cookie.
func (c BoundCookie) SetCookieHeader() string {
	return c.Name + "=" + c.Value + "; Path=/; Secure; HttpOnly; SameSite=" + c.SameSite + "; Max-Age=" + strconv.FormatInt(c.MaxAgeSeconds, 10)
}

// ClearHeader apaga o cookie (logout).
func ClearHeader(name string) string {
	return name + "=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
}

// Status da autorização.
type Status string

const (
	Authorized      Status = "AUTHORIZED"       // sessão vinculada e cookie curto válido
	Unbound         Status = "UNBOUND"          // cookie longo sem sessão DBSC; a política de quem chama decide
	RefreshRequired Status = "REFRESH_REQUIRED" // vinculada sem cookie curto válido: challenge, nunca autorizar
	RevokedS        Status = "REVOKED"          // revogada ou expirada: novo login
)

// Authorization é a decisão sobre uma requisição.
type Authorization struct {
	Status  Status
	Session *Session
}

// RegistrationOffer é a oferta de registro após o login (BK-D1).
type RegistrationOffer struct {
	Challenge  string
	Algorithms []Algorithm
	ExpiresAt  time.Time
}

// Registration é o registro aceito: sessão e primeiro cookie curto.
type Registration struct {
	Session *Session
	Cookie  BoundCookie
}

// Purpose do challenge.
type Purpose int

const (
	PurposeRegistration Purpose = iota
	PurposeRefresh
)

// Pending é um challenge pendente: Subject e LinkedRef no registro, SessionID no refresh.
type Pending struct {
	Value                         string
	Purpose                       Purpose
	Subject, LinkedRef, SessionID string
	ExpiresAt                     time.Time
}

// ChallengeStore guarda challenges; Consume remove de forma atômica (cada um vale uma vez).
type ChallengeStore interface {
	Put(Pending) error
	Consume(value string) (*Pending, error)
}

// SessionStore é a tabela de sessões; em produção, o registry com um único escritor.
type SessionStore interface {
	// Bind é a inserção condicional de BK-D22: grava a sessão só se o hash do cookie não tiver sessão vinculada,
	// não revogada e não vencida em now, e devolve false sem gravar se tiver. Num armazenamento compartilhado entre
	// gates, a checagem e a gravação são uma operação só do armazenamento (transação ou inserção condicional).
	Bind(s *Session, now time.Time) (bool, error)
	Find(id string) (*Session, error)
	FindByLinkedRef(ref string) (string, bool, error)
	Revoke(id string, r RevocationReason) error
	Revocation(id string) (RevocationReason, bool, error)
}

// Events recebe só metadados; nunca JWT, challenge ou cookie.
type Events interface {
	Registered(*Session)
	Refreshed(*Session)
	Refused(Reason)
	RevokedS(*Session, RevocationReason)
}

// NoEvents descarta tudo.
type NoEvents struct{}

func (NoEvents) Registered(*Session)                 {}
func (NoEvents) Refreshed(*Session)                  {}
func (NoEvents) Refused(Reason)                      {}
func (NoEvents) RevokedS(*Session, RevocationReason) {}

// MaxChallengeTTL é o teto do challenge (BK-D1).
const MaxChallengeTTL = 5 * time.Minute

const cookieMACContext = "possessio-dbsc-cookie-v1"

// Config é a configuração. Padrões: challenge de 5 min, cookie __Host-dbsc de 10 min com SameSite=Lax, sessão de
// 12 h, folga de 60 s, typ dbsc+jwt e chave no claim key. CookieKey (≥ 32 bytes, igual em todos os nós) é obrigatória.
type Config struct {
	Clock           server.Clock
	CookieKey       []byte
	CookieName      string
	SameSite        string
	CookieLifetime  time.Duration
	ChallengeTTL    time.Duration
	SessionLifetime time.Duration
	ClockSkew       *time.Duration
	ExpectedTyp     *string // nil: dbsc+jwt; ponteiro para "" desliga a checagem
	KeyClaim        string
	Events          Events
	Challenges      ChallengeStore
	Sessions        SessionStore
}

// Server termina o DBSC.
type Server struct {
	clock                                    server.Clock
	cookieKey                                []byte
	cookieName, sameSite, keyClaim           string
	expectedTyp                              string
	cookieLifetime, challengeTTL, sessionLft time.Duration
	skew                                     time.Duration
	events                                   Events
	challenges                               ChallengeStore
	sessions                                 SessionStore
}

// ErrConfig marca configuração que enfraqueceria o cookie ou o challenge.
var ErrConfig = errors.New("configuração DBSC inválida")

// New valida a configuração e monta o servidor.
func New(c Config) (*Server, error) {
	s := &Server{clock: c.Clock, cookieName: "__Host-dbsc", sameSite: "Lax", keyClaim: "key", expectedTyp: "dbsc+jwt",
		cookieLifetime: 10 * time.Minute, challengeTTL: MaxChallengeTTL, sessionLft: 12 * time.Hour, skew: 60 * time.Second,
		events: c.Events, challenges: c.Challenges, sessions: c.Sessions}
	if s.clock == nil {
		s.clock = time.Now
	}
	if len(c.CookieKey) < 32 {
		return nil, errors.Join(ErrConfig, errors.New("a chave do cookie precisa de pelo menos 32 bytes"))
	}
	s.cookieKey = append([]byte(nil), c.CookieKey...)
	if c.CookieName != "" {
		if !strings.HasPrefix(c.CookieName, "__Host-") || len(c.CookieName) == len("__Host-") || !token(c.CookieName) {
			return nil, errors.Join(ErrConfig, errors.New("o cookie curto precisa do prefixo __Host-"))
		}
		s.cookieName = c.CookieName
	}
	if c.SameSite != "" {
		if c.SameSite != "Lax" && c.SameSite != "Strict" {
			return nil, errors.Join(ErrConfig, errors.New("SameSite precisa ser Lax ou Strict"))
		}
		s.sameSite = c.SameSite
	}
	for _, d := range []struct {
		v   time.Duration
		dst *time.Duration
		max time.Duration
	}{{c.CookieLifetime, &s.cookieLifetime, 0}, {c.ChallengeTTL, &s.challengeTTL, MaxChallengeTTL}, {c.SessionLifetime, &s.sessionLft, 0}} {
		if d.v == 0 {
			continue
		}
		if d.v < 0 || (d.max > 0 && d.v > d.max) {
			return nil, errors.Join(ErrConfig, errors.New("duração fora do intervalo"))
		}
		*d.dst = d.v
	}
	if c.ClockSkew != nil {
		if *c.ClockSkew < 0 {
			return nil, errors.Join(ErrConfig, errors.New("folga inválida"))
		}
		s.skew = *c.ClockSkew
	}
	if c.ExpectedTyp != nil {
		s.expectedTyp = *c.ExpectedTyp
	}
	if c.KeyClaim != "" {
		s.keyClaim = c.KeyClaim
	}
	if s.events == nil {
		s.events = NoEvents{}
	}
	if s.challenges == nil {
		s.challenges = NewMemoryChallenges(s.clock)
	}
	if s.sessions == nil {
		s.sessions = NewMemorySessions()
	}
	return s, nil
}

// CookieName é o nome do cookie curto, para apagá-lo com ClearHeader.
func (s *Server) CookieName() string { return s.cookieName }

// LinkRef é o hash do cookie de sessão longo: é o que se guarda para vincular, nunca o cookie.
func LinkRef(appSessionCookie string) string { return b64(sha(appSessionCookie)) }

// OfferRegistration emite, depois de um login bem-sucedido, o challenge de uso único do registro (BK-D1).
func (s *Server) OfferRegistration(subject, appSessionCookie string) (*RegistrationOffer, error) {
	if subject == "" || appSessionCookie == "" {
		return nil, errors.New("subject e cookie de sessão são obrigatórios")
	}
	exp := s.clock().Add(s.challengeTTL)
	v := randomToken(32)
	if err := s.challenges.Put(Pending{Value: v, Purpose: PurposeRegistration, Subject: subject, LinkedRef: LinkRef(appSessionCookie), ExpiresAt: exp}); err != nil {
		return nil, err
	}
	return &RegistrationOffer{v, append([]Algorithm(nil), Algorithms...), exp}, nil
}

// Register verifica o JWT de registro, guarda o thumbprint da chave nova e emite o primeiro cookie curto (BK-D2).
func (s *Server) Register(jwt string, assurance KeyAssurance) (*Registration, error) {
	r, err := s.register(jwt, assurance)
	s.refused(err)
	return r, err
}

func (s *Server) register(jwt string, assurance KeyAssurance) (*Registration, error) {
	t, err := parseJWT(jwt)
	if err != nil {
		return nil, err
	}
	alg, err := parseAlg(t.header["alg"])
	if err != nil {
		return nil, err
	}
	if err := s.checkTyp(t); err != nil {
		return nil, err
	}
	key, err := importKey(t.payload[s.keyClaim], alg)
	if err != nil {
		return nil, err
	}
	if !verify(key.key, alg, t.signingInput, t.signature) {
		return nil, fail(Signature)
	}
	if err := s.checkIat(t); err != nil {
		return nil, err
	}
	p, err := s.consume(t, PurposeRegistration)
	if err != nil {
		return nil, err
	}
	now := s.clock()
	if assurance == "" {
		assurance = Unknown
	}
	sess := &Session{ID: randomToken(16), Subject: p.Subject, JKT: key.jkt, PublicJWK: key.canonical, Algorithm: alg,
		Assurance: assurance, LinkedRef: p.LinkedRef, CreatedAt: now, ExpiresAt: now.Add(s.sessionLft)}
	// O primeiro vínculo vale: uma segunda oferta para o mesmo cookie não troca a chave da sessão ativa, nem em
	// outro gate sobre o mesmo armazenamento, porque a checagem e a gravação são a inserção condicional dele.
	if ok, err := s.sessions.Bind(sess, now); err != nil {
		return nil, err
	} else if !ok {
		return nil, fail(AlreadyBound)
	}
	s.events.Registered(sess)
	return &Registration{sess, s.cookieFor(sess)}, nil
}

func (s *Server) refused(err error) {
	var e *Error
	if errors.As(err, &e) {
		s.events.Refused(e.Reason)
	}
}

// OfferRefresh emite o challenge de uso único para o refresh de uma sessão ativa (BK-D4).
func (s *Server) OfferRefresh(sessionID string) (string, error) {
	if _, err := s.active(sessionID); err != nil {
		s.refused(err)
		return "", err
	}
	v := randomToken(32)
	if err := s.challenges.Put(Pending{Value: v, Purpose: PurposeRefresh, SessionID: sessionID, ExpiresAt: s.clock().Add(s.challengeTTL)}); err != nil {
		return "", err
	}
	return v, nil
}

// Refresh verifica o JWT contra a chave registrada (qualquer chave enviada é ignorada) e emite um cookie novo.
func (s *Server) Refresh(sessionID, jwt string) (*BoundCookie, error) {
	c, err := s.refresh(sessionID, jwt)
	s.refused(err)
	return c, err
}

func (s *Server) refresh(sessionID, jwt string) (*BoundCookie, error) {
	sess, err := s.active(sessionID)
	if err != nil {
		return nil, err
	}
	t, err := parseJWT(jwt)
	if err != nil {
		return nil, err
	}
	alg, err := parseAlg(t.header["alg"])
	if err != nil {
		return nil, err
	}
	if alg != sess.Algorithm {
		return nil, fail(AlgorithmR)
	}
	if err := s.checkTyp(t); err != nil {
		return nil, err
	}
	reg, err := importKey(sess.PublicJWK, sess.Algorithm)
	if err != nil {
		return nil, err
	}
	if !verify(reg.key, alg, t.signingInput, t.signature) {
		return nil, fail(Signature)
	}
	if err := s.checkIat(t); err != nil {
		return nil, err
	}
	p, err := s.consume(t, PurposeRefresh)
	if err != nil {
		return nil, err
	}
	if p.SessionID != sessionID {
		return nil, fail(Challenge)
	}
	if _, err := s.active(sessionID); err != nil { // revogada entre a checagem e agora
		return nil, err
	}
	s.events.Refreshed(sess)
	c := s.cookieFor(sess)
	return &c, nil
}

// Authorize decide sobre uma requisição (BK-D3). Uma vez vinculada, a sessão só é autorizada com um cookie curto
// válido dela; o cookie longo sozinho nunca basta. Erro do armazenamento é dependência fora do ar.
func (s *Server) Authorize(appSessionCookie, boundCookie string) (Authorization, error) {
	if appSessionCookie == "" {
		return Authorization{Status: Unbound}, nil
	}
	id, ok, err := s.sessions.FindByLinkedRef(LinkRef(appSessionCookie))
	if err != nil {
		return Authorization{}, err
	}
	if !ok {
		return Authorization{Status: Unbound}, nil
	}
	sess, err := s.sessions.Find(id)
	if err != nil {
		return Authorization{}, err
	}
	_, revoked, err := s.sessions.Revocation(id)
	if err != nil {
		return Authorization{}, err
	}
	if sess == nil || revoked || !s.clock().Before(sess.ExpiresAt) {
		return Authorization{RevokedS, sess}, nil
	}
	if !s.cookieValid(boundCookie, id) {
		return Authorization{RefreshRequired, sess}, nil
	}
	return Authorization{Authorized, sess}, nil
}

// Revoke revoga; a sessão nunca mais é renovada nem autorizada (BK-D5).
func (s *Server) Revoke(sessionID string, r RevocationReason) error {
	sess, err := s.sessions.Find(sessionID)
	if err != nil || sess == nil {
		return err
	}
	if _, revoked, err := s.sessions.Revocation(sessionID); err != nil || revoked {
		return err
	}
	if err := s.sessions.Revoke(sessionID, r); err != nil {
		return err
	}
	s.events.RevokedS(sess, r)
	return nil
}

// RevokeLinked revoga a sessão vinculada ao cookie longo (logout do app).
func (s *Server) RevokeLinked(appSessionCookie string, r RevocationReason) error {
	id, ok, err := s.sessions.FindByLinkedRef(LinkRef(appSessionCookie))
	if err != nil || !ok {
		return err
	}
	return s.Revoke(id, r)
}

func (s *Server) active(id string) (*Session, error) {
	sess, err := s.sessions.Find(id)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		return nil, fail(UnknownSession)
	}
	if _, revoked, err := s.sessions.Revocation(id); err != nil {
		return nil, err
	} else if revoked {
		return nil, fail(Revoked)
	}
	if !s.clock().Before(sess.ExpiresAt) {
		if err := s.Revoke(id, SessionExpired); err != nil {
			return nil, err
		}
		return nil, fail(Expired)
	}
	return sess, nil
}

func (s *Server) checkTyp(t *jwtParts) error {
	if s.expectedTyp != "" && t.header["typ"] != s.expectedTyp {
		return fail(Typ)
	}
	return nil
}

// checkIat: iat é opcional; presente, precisa estar na janela do challenge.
func (s *Server) checkIat(t *jwtParts) error {
	iat, present := t.payload["iat"]
	if !present || iat == nil {
		return nil
	}
	v, ok := iat.(int64)
	if !ok {
		return fail(Iat)
	}
	now := s.clock().Unix()
	if v < now-int64(s.challengeTTL/time.Second)-int64(s.skew/time.Second) || v > now+int64(s.skew/time.Second) {
		return fail(Iat)
	}
	return nil
}

func (s *Server) consume(t *jwtParts, purpose Purpose) (*Pending, error) {
	jti, ok := t.payload["jti"].(string)
	if !ok || jti == "" || len(jti) > 256 {
		return nil, fail(Challenge)
	}
	p, err := s.challenges.Consume(jti)
	if err != nil {
		return nil, err
	}
	if p == nil || p.Purpose != purpose || !s.clock().Before(p.ExpiresAt) {
		return nil, fail(Challenge)
	}
	return p, nil
}

func (s *Server) cookieFor(sess *Session) BoundCookie {
	exp := s.clock().Add(s.cookieLifetime)
	sec := exp.Unix()
	v := sess.ID + "." + strconv.FormatInt(sec, 10) + "." + b64(s.mac(sess.ID, sec))
	return BoundCookie{s.cookieName, v, exp, int64(s.cookieLifetime / time.Second), s.sameSite}
}

func (s *Server) cookieValid(value, sessionID string) bool {
	if value == "" {
		return false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 || parts[0] != sessionID {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return false
	}
	tag, err := decode(parts[2])
	// base64url canônico: os bits finais ignorados pelo decodificador não podem variar
	if err != nil || b64(tag) != parts[2] || !hmac.Equal(tag, s.mac(sessionID, exp)) {
		return false
	}
	return s.clock().Unix() < exp
}

func (s *Server) mac(sessionID string, exp int64) []byte {
	m := hmac.New(sha256.New, s.cookieKey)
	m.Write([]byte(cookieMACContext + "|" + sessionID + "|" + strconv.FormatInt(exp, 10)))
	return m.Sum(nil)
}

func token(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b64(b)
}

func sha(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// ---- JWT e chaves ----

const maxJWTLength = 16 * 1024

type jwtParts struct {
	header, payload map[string]any
	signingInput    string
	signature       []byte
}

func decode(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return nil, errors.New("base64url inválido")
		}
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func parseJWT(jwt string) (*jwtParts, error) {
	if jwt == "" || len(jwt) > maxJWTLength {
		return nil, fail(Malformed)
	}
	p := strings.Split(strings.TrimSpace(jwt), ".")
	if len(p) != 3 || p[0] == "" || p[1] == "" || p[2] == "" {
		return nil, fail(Malformed)
	}
	hb, e1 := decode(p[0])
	pb, e2 := decode(p[1])
	sig, e3 := decode(p[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return nil, fail(Malformed)
	}
	h, e1 := jsonstrict.ParseObject(string(hb))
	pl, e2 := jsonstrict.ParseObject(string(pb))
	if e1 != nil || e2 != nil {
		return nil, fail(Malformed)
	}
	if _, crit := h["crit"]; crit {
		return nil, fail(Malformed)
	}
	return &jwtParts{h, pl, p[0] + "." + p[1], sig}, nil
}

func parseAlg(v any) (Algorithm, error) {
	switch v {
	case "ES256":
		return ES256, nil
	case "RS256":
		return RS256, nil
	}
	return "", fail(AlgorithmR)
}

const (
	minRSABits = 2048
	maxRSABits = 8192
)

var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

type imported struct {
	key       crypto.PublicKey
	canonical map[string]any
	jkt       string
}

// importKey é a importação estrita da chave pública do navegador (BK-D2, BK-D6).
func importKey(v any, alg Algorithm) (*imported, error) {
	jwk, ok := v.(map[string]any)
	if !ok {
		return nil, fail(Key)
	}
	for _, m := range privateMembers {
		if _, has := jwk[m]; has {
			return nil, fail(Key)
		}
	}
	out := &imported{canonical: map[string]any{}}
	if alg == ES256 {
		k, err := server.P256PublicKey(jwk)
		if err != nil {
			return nil, fail(Key)
		}
		out.key = k
		out.canonical = map[string]any{"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]}
	} else {
		if jwk["kty"] != "RSA" {
			return nil, fail(Key)
		}
		n, err1 := unsignedCanonical(jwk["n"])
		e, err2 := unsignedCanonical(jwk["e"])
		if err1 != nil || err2 != nil {
			return nil, fail(Key)
		}
		if n.BitLen() < minRSABits || n.BitLen() > maxRSABits {
			return nil, fail(Key)
		}
		if e.Bit(0) == 0 || e.Cmp(big.NewInt(3)) < 0 || e.BitLen() > 31 {
			return nil, fail(Key)
		}
		out.key = &rsa.PublicKey{N: n, E: int(e.Int64())}
		out.canonical = map[string]any{"kty": "RSA", "n": jwk["n"], "e": jwk["e"]}
	}
	jkt, err := server.Thumbprint(out.canonical)
	if err != nil {
		return nil, fail(Key)
	}
	out.jkt = jkt
	return out, nil
}

// unsignedCanonical: inteiro sem sinal em base64url canônico, sem zero à esquerda.
func unsignedCanonical(v any) (*big.Int, error) {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, errors.New("inteiro ausente")
	}
	b, err := decode(s)
	if err != nil || len(b) == 0 || b[0] == 0 || b64(b) != s {
		return nil, errors.New("inteiro não canônico")
	}
	return new(big.Int).SetBytes(b), nil
}

func verify(key crypto.PublicKey, alg Algorithm, signingInput string, sig []byte) bool {
	h := sha256.Sum256([]byte(signingInput))
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if alg != ES256 || len(sig) != 64 {
			return false
		}
		return ecdsa.Verify(k, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	case *rsa.PublicKey:
		if alg != RS256 || len(sig) != (k.N.BitLen()+7)/8 {
			return false
		}
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	}
	return false
}

// ---- nomes de transmissão (BK-D7) ----

// Nomes de transmissão conferidos contra o First Public Working Draft da W3C (WebAppSec, 21/08/2025), seções 9.1 a
// 9.4, que é o que o Chrome envia com o DBSC ligado. Mudou o rascunho, mude WireSpecVersion junto com os nomes.
const (
	WireVerified           = true
	WireSpecVersion        = "W3C FPWD 2025-08-21"
	WireRegistrationHeader = "Secure-Session-Registration"
	WireResponseHeader     = "Secure-Session-Response"
	WireChallengeHeader    = "Secure-Session-Challenge"
	WireSessionIDHeader    = "Sec-Secure-Session-Id"
)

// RegistrationHeaderValue é o valor do cabeçalho de registro: algoritmos, caminho do endpoint e challenge.
func RegistrationHeaderValue(o *RegistrationOffer, path string) (string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", errors.New("caminho precisa começar com /")
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("/-._~", c) >= 0) {
			return "", errors.New("caractere não permitido no caminho")
		}
	}
	algs := make([]string, len(o.Algorithms))
	for i, a := range o.Algorithms {
		algs[i] = string(a)
	}
	return "(" + strings.Join(algs, " ") + `);path="` + path + `";challenge="` + o.Challenge + `"`, nil
}

// ChallengeHeaderValue é o valor do cabeçalho de challenge de refresh.
func ChallengeHeaderValue(challenge, sessionID string) string {
	return `"` + challenge + `";id="` + sessionID + `"`
}

// ---- armazenamento em memória (um nó só e testes) ----

// MemoryChallenges descarta os vencidos a cada emissão.
type MemoryChallenges struct {
	mu      sync.Mutex
	clock   server.Clock
	pending map[string]Pending
}

// NewMemoryChallenges cria o armazenamento.
func NewMemoryChallenges(c server.Clock) *MemoryChallenges {
	return &MemoryChallenges{clock: c, pending: map[string]Pending{}}
}

// Put guarda.
func (m *MemoryChallenges) Put(p Pending) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	for k, x := range m.pending {
		if !x.ExpiresAt.After(now) {
			delete(m.pending, k)
		}
	}
	m.pending[p.Value] = p
	return nil
}

// Consume remove e devolve.
func (m *MemoryChallenges) Consume(v string) (*Pending, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[v]
	if !ok {
		return nil, nil
	}
	delete(m.pending, v)
	return &p, nil
}

// MemorySessions guarda sessões em memória.
type MemorySessions struct {
	mu       sync.Mutex
	sessions map[string]*Session
	byRef    map[string]string
	revoked  map[string]RevocationReason
}

// NewMemorySessions cria o armazenamento.
func NewMemorySessions() *MemorySessions {
	return &MemorySessions{sessions: map[string]*Session{}, byRef: map[string]string{}, revoked: map[string]RevocationReason{}}
}

// Bind grava se o cookie não tiver sessão ativa em now (BK-D22); checagem e gravação sob o mesmo lock.
func (m *MemorySessions) Bind(s *Session, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.byRef[s.LinkedRef]; ok {
		_, revoked := m.revoked[id]
		if cur := m.sessions[id]; cur != nil && !revoked && now.Before(cur.ExpiresAt) {
			return false, nil
		}
	}
	m.sessions[s.ID] = s
	m.byRef[s.LinkedRef] = s.ID
	return true, nil
}

// Find busca; nil sem sessão.
func (m *MemorySessions) Find(id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id], nil
}

// FindByLinkedRef é a sessão mais recente vinculada ao hash do cookie longo.
func (m *MemorySessions) FindByLinkedRef(ref string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byRef[ref]
	return id, ok, nil
}

// Revoke marca a revogação (a primeira vale).
func (m *MemorySessions) Revoke(id string, r RevocationReason) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[id]; ok {
		if _, done := m.revoked[id]; !done {
			m.revoked[id] = r
		}
	}
	return nil
}

// Revocation diz se e por que foi revogada.
func (m *MemorySessions) Revocation(id string) (RevocationReason, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.revoked[id]
	return r, ok, nil
}
