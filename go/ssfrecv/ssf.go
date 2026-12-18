// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package ssfrecv é o receptor de sinais de segurança do gate (S-0063): SETs (RFC 8417) do OpenID Shared Signals
// Framework 1.0, com eventos CAEP 1.0 e RISC 1.0, por entrega push (RFC 8935) ou poll (RFC 8936).
//
// O receptor não guarda o evento: traduz cada um numa de três marcas por sujeito, que o gate confere a cada access
// token já verificado (BK-RV10):
//
//	corte    tokens do sujeito emitidos até o instante do evento caem (iat <= corte)
//	bloqueio a conta está desativada; cai todo token do sujeito até a reativação
//	sessão   tokens com aquele sid caem
//
// O sujeito vira chave por hash de emissor e sub (o sub nunca é guardado em claro). Evento que o gate não sabe
// aplicar é aceito e só registrado: o transmissor não reenvia o que já foi entregue.
package ssfrecv

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// Bases dos tipos de evento.
const (
	CAEP = "https://schemas.openid.net/secevent/caep/event-type/"
	RISC = "https://schemas.openid.net/secevent/risc/event-type/"
	SSF  = "https://schemas.openid.net/secevent/ssf/event-type/"
)

// Métodos de entrega do SSF 1.0 §6.1.
const (
	DeliveryPush = "urn:ietf:rfc:8935"
	DeliveryPoll = "urn:ietf:rfc:8936"
)

// ErrUnavailable é o armazenamento fora do ar: o SET não é confirmado e o transmissor reenvia.
var ErrUnavailable = errors.New("armazenamento de revogação indisponível")

// Store guarda as marcas. Todas as escritas mantêm o mais novo: um evento atrasado nunca desfaz um mais recente.
type Store interface {
	// SeenSET diz se o jti do SET já foi gravado, sem gravar.
	SeenSET(jti string) (bool, error)
	// FirstSET grava o jti do SET; false se já existia.
	FirstSET(jti string, ttl time.Duration) (bool, error)
	// Cut guarda o corte do sujeito se at for maior que o atual.
	Cut(subject string, at int64, ttl time.Duration) error
	// SetBlocked guarda o estado da conta se at for mais novo que o do estado atual.
	SetBlocked(subject string, blocked bool, at int64) error
	// RevokeSession marca a sessão.
	RevokeSession(session string, ttl time.Duration) error
	// Marks devolve o corte (0 = nenhum), se a conta está bloqueada e se a sessão está marcada.
	Marks(subject, session string) (cut int64, blocked, sessionRevoked bool, err error)
}

// SubjectKey é a chave do sujeito: hash de emissor e sub.
func SubjectKey(iss, sub string) string { return key("sub", iss, sub) }

// SessionKey é a chave da sessão: hash de emissor e sid.
func SessionKey(iss, sid string) string { return key("sid", iss, sid) }

func key(kind, iss, v string) string {
	h := sha256.Sum256([]byte(kind + "\n" + iss + "\n" + v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Config é o receptor de um transmissor.
type Config struct {
	Issuer        string               // iss do transmissor (SSF §4.1.6)
	Audience      string               // aud que o stream usa para este receptor
	Keys          *server.JwksResolver // JWKS do transmissor
	Algs          map[string]bool      // vazio = RS256 e ES256
	SubjectIssuer string               // emissor dos tokens, para sujeito opaque; vazio = Issuer
	Retain        time.Duration        // vida das marcas de corte e sessão; >= vida máxima do access token
	MaxAge        time.Duration        // SET com iat mais velho é recusado
	Skew          time.Duration
	Clock         server.Clock
}

// Error é a recusa de um SET, nos códigos do RFC 8935 §2.4.
type Error struct{ Code, Description string }

func (e *Error) Error() string { return e.Code + ": " + e.Description }

func fail(code, d string) *Error { return &Error{code, d} }

// Outcome é o que um SET causou; nunca carrega o sub em claro.
type Outcome struct {
	JTI       string
	Events    []string // nomes curtos: caep/session-revoked, risc/account-disabled...
	Actions   []string // cut, block, unblock, session, none
	Subject   string   // SubjectKey, ou vazio
	Duplicate bool
	Note      string
	State     string // o state de um evento ssf/verification (SSF 1.0 §8.1.4)
}

// Receiver processa SETs.
type Receiver struct {
	cfg   Config
	store Store
}

// NewReceiver monta o receptor.
func NewReceiver(cfg Config, store Store) *Receiver {
	if cfg.SubjectIssuer == "" {
		cfg.SubjectIssuer = cfg.Issuer
	}
	if cfg.Retain <= 0 {
		cfg.Retain = 24 * time.Hour
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 24 * time.Hour
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Receiver{cfg: cfg, store: store}
}

type subject struct {
	iss, sub, sid string
	unsupported   string // formato que o gate não casa com token
}

// Process valida e aplica um SET. Devolve *Error para recusa do SET (400 no push, setErrs no poll) e ErrUnavailable
// embrulhado quando o armazenamento falha (o SET não é confirmado).
func (r *Receiver) Process(set string) (Outcome, error) {
	var out Outcome
	header, claims, _, err := server.VerifySignedJWT(set, r.cfg.Keys, r.cfg.Algs)
	if err != nil {
		switch err.(*server.TokenError).Reason {
		case "UNKNOWN_KEY":
			return out, fail("invalid_key", "unknown signing key")
		case "SIGNATURE":
			return out, fail("authentication_failed", "signature does not verify")
		default:
			return out, fail("invalid_request", "not a signed SET")
		}
	}
	if typ, _ := header["typ"].(string); !strings.EqualFold(typ, "secevent+jwt") && !strings.EqualFold(typ, "application/secevent+jwt") {
		return out, fail("invalid_request", "typ must be secevent+jwt")
	}
	if claims["iss"] != r.cfg.Issuer {
		return out, fail("invalid_issuer", "issuer not configured for this receiver")
	}
	if !hasAud(claims["aud"], r.cfg.Audience) {
		return out, fail("invalid_audience", "audience does not match")
	}
	_, hasSub := claims["sub"]
	_, hasExp := claims["exp"]
	if hasSub || hasExp {
		return out, fail("invalid_request", "sub and exp are not allowed in an SSF SET")
	}
	now := r.cfg.Clock().Unix()
	iat, ok := claims["iat"].(int64)
	skew := int64(r.cfg.Skew / time.Second)
	if !ok || iat > now+skew || iat < now-int64(r.cfg.MaxAge/time.Second) {
		return out, fail("invalid_request", "iat missing, in the future or too old")
	}
	jti, ok := claims["jti"].(string)
	if !ok || jti == "" || len(jti) > 256 {
		return out, fail("invalid_request", "jti missing")
	}
	out.JTI = jti
	events, ok := claims["events"].(map[string]any)
	if !ok || len(events) == 0 {
		return out, fail("invalid_request", "events missing")
	}
	type item struct {
		name string
		body map[string]any
	}
	var items []item
	for uri, v := range events {
		body, ok := v.(map[string]any)
		if !ok {
			return out, fail("invalid_request", "event body must be an object")
		}
		items = append(items, item{short(uri), body})
	}
	// sujeito: sub_id no topo (SSF §4.1.2); subject dentro do evento só nos eventos antigos do CAEP e do RISC
	raw, has := claims["sub_id"]
	if !has && len(items) == 1 {
		raw, has = items[0].body["subject"]
	}
	if !has {
		return out, fail("invalid_request", "sub_id missing")
	}
	subj, perr := r.subject(raw)
	if perr != nil {
		return out, perr
	}
	// marcas que este SET pede, antes de gravar o jti: recusa de evento mal formado não queima o jti
	type act struct {
		kind string
		at   int64
	}
	var acts []act
	for _, it := range items {
		kind, at, perr := r.action(it.name, it.body, subj, iat, now)
		if perr != nil {
			return out, perr
		}
		out.Events = append(out.Events, it.name)
		if it.name == "ssf/verification" {
			out.State, _ = it.body["state"].(string)
		}
		out.Actions = append(out.Actions, kind)
		if kind != "none" {
			acts = append(acts, act{kind, at})
		}
	}
	if subj.sub != "" {
		out.Subject = SubjectKey(subj.iss, subj.sub)
	}
	if subj.unsupported != "" {
		out.Note = "subject format not matched to tokens: " + subj.unsupported
	}
	// O jti só é gravado depois das marcas (BK-RV12): gravado antes, uma falha no meio não teria volta, porque o
	// reenvio do transmissor seria tomado por repetido e a revogação que faltou nunca seria aplicada. SET já
	// gravado não aplica nada de novo; dois envios simultâneos do mesmo SET aplicam as mesmas marcas.
	seen, err := r.store.SeenSET(jti)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if seen {
		out.Duplicate = true
		return out, nil
	}
	for _, a := range acts {
		if err := r.apply(a.kind, a.at, subj); err != nil {
			return out, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
	}
	first, err := r.store.FirstSET(jti, r.cfg.MaxAge+r.cfg.Skew)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	out.Duplicate = !first
	return out, nil
}

func (r *Receiver) apply(kind string, at int64, s subject) error {
	sk := SubjectKey(s.iss, s.sub)
	switch kind {
	case "cut":
		return r.store.Cut(sk, at, r.cfg.Retain)
	case "block":
		if err := r.store.Cut(sk, at, r.cfg.Retain); err != nil {
			return err
		}
		return r.store.SetBlocked(sk, true, at)
	case "unblock":
		return r.store.SetBlocked(sk, false, at)
	case "session":
		return r.store.RevokeSession(SessionKey(s.iss, s.sid), r.cfg.Retain)
	}
	return nil
}

// action traduz um evento numa marca (BK-RV04, BK-RV05). at é o event_timestamp, ou o iat do SET; nunca no futuro.
func (r *Receiver) action(name string, body map[string]any, s subject, iat, now int64) (string, int64, *Error) {
	at := iat
	if v, has := body["event_timestamp"]; has {
		switch t := v.(type) {
		case int64:
			at = t
		case float64:
			at = int64(t)
		default:
			return "", 0, fail("invalid_request", "event_timestamp must be a number")
		}
	}
	if at > now {
		at = now
	}
	user := s.sub != ""
	kind := "none"
	switch name {
	case "caep/session-revoked", "risc/sessions-revoked":
		switch {
		case s.sid != "" && name == "caep/session-revoked":
			kind = "session"
		case user:
			kind = "cut"
		}
	case "caep/token-claims-change", "risc/credential-compromise", "risc/account-credential-change-required":
		if user {
			kind = "cut"
		}
	case "caep/credential-change":
		if ct, _ := body["change_type"].(string); user && (ct == "revoke" || ct == "delete") {
			kind = "cut"
		}
	case "caep/assurance-level-change":
		if d, _ := body["change_direction"].(string); user && d == "decrease" {
			kind = "cut"
		}
	case "caep/device-compliance-change":
		if c, _ := body["current_status"].(string); user && c == "not-compliant" {
			kind = "cut"
		}
	case "risc/account-disabled", "risc/account-purged":
		if user {
			kind = "block"
		}
	case "risc/account-enabled":
		if user {
			kind = "unblock"
		}
	}
	return kind, at, nil
}

// subject lê sub_id (SSF §3, RFC 9493). Casa com token: iss_sub, opaque (sub do emissor dos tokens) e complex com
// user e session. Os demais formatos são aceitos e marcados como não casados.
func (r *Receiver) subject(raw any) (subject, *Error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return subject{}, fail("invalid_request", "sub_id must be an object")
	}
	f, _ := m["format"].(string)
	if f == "" {
		f, _ = m["subject_type"].(string) // nome antigo do RISC, ainda visto em transmissores em produção
	}
	switch f {
	case "complex":
		var s subject
		if u, has := m["user"]; has {
			us, err := r.subject(u)
			if err != nil {
				return subject{}, err
			}
			s.iss, s.sub, s.unsupported = us.iss, us.sub, us.unsupported
		}
		if v, has := m["session"]; has {
			sm, _ := v.(map[string]any)
			sf, _ := sm["format"].(string)
			id, _ := sm["id"].(string)
			if sf != "opaque" || id == "" {
				return subject{}, fail("invalid_request", "session must be an opaque subject")
			}
			s.sid = id
			if s.iss == "" {
				s.iss = r.cfg.SubjectIssuer
			}
		}
		return s, nil
	case "iss_sub":
		iss, _ := m["iss"].(string)
		sub, _ := m["sub"].(string)
		if iss == "" || sub == "" {
			return subject{}, fail("invalid_request", "iss_sub needs iss and sub")
		}
		return subject{iss: iss, sub: sub}, nil
	case "opaque":
		id, _ := m["id"].(string)
		if id == "" {
			return subject{}, fail("invalid_request", "opaque needs id")
		}
		return subject{iss: r.cfg.SubjectIssuer, sub: id}, nil
	case "":
		return subject{}, fail("invalid_request", "subject format missing")
	}
	return subject{unsupported: f}, nil
}

func short(uri string) string {
	for _, b := range []struct{ base, name string }{{CAEP, "caep/"}, {RISC, "risc/"}, {SSF, "ssf/"}} {
		if strings.HasPrefix(uri, b.base) {
			return b.name + strings.TrimPrefix(uri, b.base)
		}
	}
	return "other"
}

func hasAud(v any, want string) bool {
	if want == "" {
		return true
	}
	if v == want {
		return true
	}
	if l, ok := v.([]any); ok {
		for _, a := range l {
			if a == want {
				return true
			}
		}
	}
	return false
}

// Revoked responde ao gate se um access token verificado caiu por sinal: "" vale, BLOCKED, REVOKED ou SESSION.
// Token sem iat diante de um corte cai: não há como provar que é posterior (BK-RV10).
func (r *Receiver) Revoked(iss, sub, sid string, iat int64, hasIat bool) (string, error) {
	sess := ""
	if sid != "" {
		sess = SessionKey(iss, sid)
	}
	cut, blocked, srev, err := r.store.Marks(SubjectKey(iss, sub), sess)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	switch {
	case blocked:
		return "BLOCKED", nil
	case cut > 0 && (!hasIat || iat <= cut):
		return "REVOKED", nil
	case srev:
		return "SESSION", nil
	}
	return "", nil
}

// ParseConfig lê o arquivo de POSSESSIO_SSF_CONFIG (BK-RV01).
func ParseConfig(text string) (File, error) {
	var f File
	m, err := jsonstrict.ParseObject(text)
	if err != nil {
		return f, errors.New("ssf: JSON inválido")
	}
	str := func(k string, req bool) string {
		v, ok := m[k].(string)
		if req && (!ok || v == "") && err == nil {
			err = fmt.Errorf("ssf: %s obrigatório", k)
		}
		return v
	}
	num := func(k string, def, min, max int64) int64 {
		v, has := m[k]
		if !has {
			return def
		}
		n, ok := v.(int64)
		if (!ok || n < min || n > max) && err == nil {
			err = fmt.Errorf("ssf: %s entre %d e %d", k, min, max)
		}
		return n
	}
	f.Issuer = str("issuer", true)
	f.Audience = str("audience", true)
	f.SubjectIssuer = str("subjectIssuer", false)
	f.JwksURI = str("jwksUri", false)
	if j, ok := m["jwks"].(map[string]any); ok {
		f.JwksInline = j
	}
	f.Delivery = str("delivery", true)
	f.PollEndpoint = str("pollEndpoint", false)
	f.PollTokenFile = str("pollTokenFile", false)
	f.RetainSeconds = num("retainSeconds", 86400, 900, 30*86400)
	f.MaxAgeSeconds = num("maxAgeSeconds", 86400, 60, 7*86400)
	f.PollIntervalSeconds = num("pollIntervalSeconds", 5, 1, 300)
	f.SilenceAlarmSeconds = num("silenceAlarmSeconds", 0, 0, 7*86400)
	if v, ok := m["verification"].(map[string]any); ok {
		vf := &VerifyFile{}
		vf.Endpoint, _ = v["endpoint"].(string)
		vf.StreamID, _ = v["streamId"].(string)
		vf.TokenFile, _ = v["tokenFile"].(string)
		vf.IntervalSeconds = 3600
		if n, has := v["intervalSeconds"]; has {
			i, ok := n.(int64)
			if (!ok || i < 300 || i > 86400) && err == nil {
				err = errors.New("ssf: verification.intervalSeconds entre 300 e 86400")
			}
			vf.IntervalSeconds = i
		}
		if (!strings.HasPrefix(vf.Endpoint, "https://") || vf.StreamID == "" || vf.TokenFile == "") && err == nil {
			err = errors.New("ssf: verification exige endpoint https, streamId e tokenFile")
		}
		f.Verification = vf
		if f.SilenceAlarmSeconds == 0 {
			f.SilenceAlarmSeconds = 2 * vf.IntervalSeconds
		}
	} else if _, has := m["verification"]; has && err == nil {
		err = errors.New("ssf: verification é um objeto")
	}
	for _, a := range listStr(m["algs"]) {
		if !server.TokenAlgs[a] && err == nil {
			err = fmt.Errorf("ssf: algoritmo não aceito: %s", a)
		}
		f.Algs = append(f.Algs, a)
	}
	if err != nil {
		return f, err
	}
	if (f.JwksURI == "") == (f.JwksInline == nil) {
		return f, errors.New("ssf: um e só um de jwksUri e jwks")
	}
	if f.JwksURI != "" && !strings.HasPrefix(f.JwksURI, "https://") {
		return f, errors.New("ssf: jwksUri precisa ser https")
	}
	switch f.Delivery {
	case DeliveryPush:
	case DeliveryPoll:
		if !strings.HasPrefix(f.PollEndpoint, "https://") || f.PollTokenFile == "" {
			return f, errors.New("ssf: poll exige pollEndpoint https e pollTokenFile")
		}
	default:
		return f, errors.New("ssf: delivery é urn:ietf:rfc:8935 ou urn:ietf:rfc:8936")
	}
	return f, nil
}

// File é o arquivo de configuração do receptor.
type File struct {
	Issuer, Audience, SubjectIssuer string
	JwksURI                         string
	JwksInline                      map[string]any
	Algs                            []string
	Delivery                        string
	PollEndpoint, PollTokenFile     string
	RetainSeconds, MaxAgeSeconds    int64
	PollIntervalSeconds             int64
	SilenceAlarmSeconds             int64 // 0 = sem alarme; com verification, padrão 2 × intervalo (BK-RV13)
	Verification                    *VerifyFile
}

// VerifyFile pede ao transmissor, a cada intervalo, um evento de verificação (SSF 1.0 §8.1.4, BK-RV14).
type VerifyFile struct {
	Endpoint, StreamID, TokenFile string
	IntervalSeconds               int64
}

func listStr(v any) []string {
	l, _ := v.([]any)
	var out []string
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
