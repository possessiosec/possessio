// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/gate"
	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/reonboard"
	"possessiosec.com/possessio/go/reonboard/gatehost"
	"possessiosec.com/possessio/go/server"
)

// Re-onboarding com passkey nas rotas "require": "reonboard" (S-0018): só com POSSESSIO_REONBOARD_CONFIG, o JSON da
// aplicação protegida. Monta o motor (go/reonboard), o DBSC do navegador e o host do gate (go/reonboard/gatehost):
// o gate passa a servir as páginas do Possessio (criar e usar a passkey) na frente da aplicação legada.
//
//	{"appName": "Portal", "officialAddress": "portal.example.com", "rpId": "portal.example.com",
//	 "origins": ["https://portal.example.com"], "loginPath": "/login", "logoutPath": "/logout",
//	 "sessionCookie": "JSESSIONID", "loginField": {"name": "username", "format": "form", "fold": true, "trim": true},
//	 "passwordField": "password", "loginPoints": [{"path": "/api/login", "field": {"name": "email", "format": "json"}}],
//	 "publicPaths": ["/static/**"], "lang": "pt-BR", "enroll": "password", "unknownLogin": "",
//	 "brand": {"accent": "#9d4b97", "logoFile": "/etc/possessio/logo.png"},
//	 "upstream": {"url": "http://app:8080", "timeoutSeconds": 10},
//	 "directory": {"url": "https://dir.internal/lookup", "tokenFile": "/run/secrets/dir-token", "caFile": "", "timeoutSeconds": 5},
//	 "relay": {"addr": "smtp.example.com:587", "serverName": "smtp.example.com", "implicit": false, "from": "Portal <no-reply@example.com>",
//	           "usernameFile": "/run/secrets/smtp-user", "passwordFile": "/run/secrets/smtp-pass"},
//	 "store": {"file": "/var/lib/possessio/reonboard.json"}, "postureFile": "/etc/possessio/posture.json"}
//
// Chaves (base64url sem padding, ≥ 32 bytes, iguais em todas as réplicas), em arquivo: POSSESSIO_REONBOARD_PSEUDONYM_KEY_FILE,
// POSSESSIO_REONBOARD_CODE_KEY_FILE e POSSESSIO_REONBOARD_DBSC_KEY_FILE. No laboratório também direto no ambiente (sem _FILE).
// Fora do laboratório: cadastro em arquivo obrigatório ("store": {"memory": true} só no laboratório) e diretório e relay
// obrigatórios no cadastro por e-mail (enroll "email", o padrão). Estado de sessão em memória: uma réplica do gate.
type reonboardRuntime struct {
	host    *gatehost.Host
	engine  *reonboard.Engine
	store   reonboard.Store
	posture string
}

var errReonboard = errors.New("re-onboarding")

func reonboardEnabled(lookup func(string) (string, bool)) bool {
	v, ok := lookup("POSSESSIO_REONBOARD_CONFIG")
	return ok && v != ""
}

// reonboardSetup lê POSSESSIO_REONBOARD_CONFIG e monta o motor e o host. nil, nil sem a variável.
func reonboardSetup(lookup func(string) (string, bool), lab bool, clock server.Clock, audit *gate.JSONDecisionLog) (*reonboardRuntime, error) {
	path, ok := lookup("POSSESSIO_REONBOARD_CONFIG")
	if !ok || path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Clean(path)) // POSSESSIO_REONBOARD_CONFIG, do operador
	if err != nil {
		return nil, err
	}
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: JSON inválido: %v", errReonboard, err)
	}
	c := cfgReader{m: m}
	c.only("appName", "officialAddress", "rpId", "origins", "loginPath", "logoutPath", "sessionCookie", "loginField", "passwordField",
		"loginPoints", "publicPaths", "lang", "noEarly", "unknownLogin", "enroll", "brand", "upstream", "directory", "relay", "store",
		"postureFile", "minDelayMs")
	cfg := reonboard.Config{
		AppName: c.str("appName"), OfficialAddress: c.str("officialAddress"), RPID: c.str("rpId"), Origins: c.strs("origins"),
		LoginPath: c.str("loginPath"), LogoutPath: c.str("logoutPath"), SessionCookie: c.str("sessionCookie"),
		LoginField: c.field(c.obj("loginField")), PasswordField: c.str("passwordField"), PublicPaths: c.strs("publicPaths"),
		Lang: c.str("lang"), NoEarly: c.boolean("noEarly"), UnknownLogin: c.str("unknownLogin"), Enroll: c.str("enroll"),
	}
	if ms := c.integer("minDelayMs"); ms > 0 {
		cfg.MinDelay = time.Duration(ms) * time.Millisecond
	}
	for _, x := range c.list("loginPoints") {
		lp := cfgReader{m: x, at: "loginPoints"}
		lp.only("path", "field")
		cfg.LoginPoints = append(cfg.LoginPoints, reonboard.LoginPoint{Path: lp.str("path"), Field: c.field(lp.obj("field"))})
		c.merge(lp)
	}
	if b := c.obj("brand"); b != nil {
		br := cfgReader{m: b, at: "brand"}
		br.only("accent", "logoFile")
		cfg.Brand.Accent = br.str("accent")
		if f := br.str("logoFile"); f != "" {
			if cfg.Brand.Logo, err = os.ReadFile(filepath.Clean(f)); err != nil { // brand.logoFile, do operador
				return nil, fmt.Errorf("%w: brand.logoFile: %v", errReonboard, err)
			}
		}
		c.merge(br)
	}
	if c.err != nil {
		return nil, c.err
	}
	if cfg.PseudonymKey, err = reonboardKey(lookup, "POSSESSIO_REONBOARD_PSEUDONYM_KEY", lab); err != nil {
		return nil, err
	}
	if cfg.CodeKey, err = reonboardKey(lookup, "POSSESSIO_REONBOARD_CODE_KEY", lab); err != nil {
		return nil, err
	}
	dbscKey, err := reonboardKey(lookup, "POSSESSIO_REONBOARD_DBSC_KEY", lab)
	if err != nil {
		return nil, err
	}
	deps := reonboard.Deps{Clock: realClock{}, Sink: auditSink{audit}}
	// aplicação legada
	up := cfgReader{m: c.obj("upstream"), at: "upstream"}
	up.only("url", "timeoutSeconds")
	if deps.Upstream, err = gatehost.NewHTTPUpstream(up.str("url"), up.seconds("timeoutSeconds", 10)); err != nil {
		return nil, fmt.Errorf("%w: upstream.url deve ser http(s)://host[:porta]", errReonboard)
	}
	// diretório de contas (opcional no cadastro por senha)
	if d := c.obj("directory"); d != nil {
		dr := cfgReader{m: d, at: "directory"}
		dr.only("url", "tokenFile", "caFile", "timeoutSeconds")
		token, err := secretFile(dr.str("tokenFile"))
		if err != nil {
			return nil, fmt.Errorf("%w: directory.tokenFile: %v", errReonboard, err)
		}
		roots, err := caPool(dr.str("caFile"))
		if err != nil {
			return nil, fmt.Errorf("%w: directory.caFile: %v", errReonboard, err)
		}
		if deps.Directory, err = reonboard.NewHTTPDirectory(dr.str("url"), token, dr.seconds("timeoutSeconds", 5), roots); err != nil {
			return nil, fmt.Errorf("%w: directory.url deve ser https (http só no loopback)", errReonboard)
		}
		if dr.err != nil {
			return nil, dr.err
		}
	}
	// relay de e-mail (opcional no cadastro por senha)
	if r := c.obj("relay"); r != nil {
		rr := cfgReader{m: r, at: "relay"}
		rr.only("addr", "serverName", "implicit", "from", "usernameFile", "passwordFile", "caFile")
		user, err := secretFile(rr.str("usernameFile"))
		if err != nil {
			return nil, fmt.Errorf("%w: relay.usernameFile: %v", errReonboard, err)
		}
		pass, err := secretFile(rr.str("passwordFile"))
		if err != nil {
			return nil, fmt.Errorf("%w: relay.passwordFile: %v", errReonboard, err)
		}
		roots, err := caPool(rr.str("caFile"))
		if err != nil {
			return nil, fmt.Errorf("%w: relay.caFile: %v", errReonboard, err)
		}
		if rr.str("addr") == "" || rr.str("serverName") == "" || rr.str("from") == "" || user == "" || pass == "" {
			return nil, fmt.Errorf("%w: relay exige addr, serverName, from, usernameFile e passwordFile", errReonboard)
		}
		smtp := &reonboard.SMTPRelay{Addr: rr.str("addr"), ServerName: rr.str("serverName"), Implicit: rr.boolean("implicit"),
			Username: user, Password: pass, From: rr.str("from"), RootCAs: roots}
		deps.Relay = &reonboard.RetryRelay{Relay: smtp, Attempts: 3, Backoff: 500 * time.Millisecond, Sleep: realClock{}.Sleep}
		if rr.err != nil {
			return nil, rr.err
		}
	}
	// cadastro das passkeys
	st := cfgReader{m: c.obj("store"), at: "store"}
	st.only("file", "memory")
	switch {
	case st.str("file") != "":
		fs, err := reonboard.OpenFileStore(st.str("file"))
		if err != nil {
			return nil, fmt.Errorf("%w: store.file: %v", errReonboard, err)
		}
		deps.Store = fs
	case st.boolean("memory") && lab:
		deps.Store = reonboard.NewMemoryStore()
	default:
		return nil, fmt.Errorf("%w: store.file é obrigatório (memória só no laboratório)", errReonboard)
	}
	if st.err != nil || up.err != nil {
		return nil, errors.Join(st.err, up.err)
	}
	eng, err := reonboard.New(cfg, deps)
	if err != nil {
		return nil, fmt.Errorf("%w: configuração recusada pelo motor (campos, caminhos, marca, chaves, diretório e relay no cadastro por e-mail)", errReonboard)
	}
	if w := enrollRiskWarning(cfg.Enroll); w != "" {
		// BK-O95, ST-1111: o modo senha é escolha explícita do administrador; o risco fica no log da partida e na trilha
		log.Printf("possessio-gate: %s", w)
		deps.Sink.Audit("enroll_password_on", map[string]string{"risk": "high", "threat": "ST-1111"})
	}
	dbscSrv, err := gatehost.NewDBSC(clock, dbscKey)
	if err != nil {
		return nil, fmt.Errorf("%w: DBSC: %v", errReonboard, err)
	}
	host, err := gatehost.New(eng, dbscSrv)
	if err != nil {
		return nil, fmt.Errorf("%w: host: %v", errReonboard, err)
	}
	rt := &reonboardRuntime{host: host, engine: eng, store: deps.Store, posture: c.str("postureFile")}
	if rt.posture != "" {
		if err := rt.applyPosture(nil); err != nil {
			return nil, err
		}
	}
	return rt, nil
}

// applyPosture lê a postura local (gatehost.PostureChange) e aplica quando mudou. last guarda o último texto aplicado.
func (rt *reonboardRuntime) applyPosture(last *string) error {
	raw, err := rt.readPosture()
	if err != nil {
		return fmt.Errorf("%w: postureFile: %v", errReonboard, err)
	}
	if last != nil && string(raw) == *last {
		return nil
	}
	ch, err := gatehost.PostureChange(raw)
	if err != nil {
		return fmt.Errorf("%w: postureFile inválido", errReonboard)
	}
	if err := rt.engine.SetPosture(ch); err != nil {
		return fmt.Errorf("%w: postura recusada: %v", errReonboard, err)
	}
	if last != nil {
		*last = string(raw)
	}
	return nil
}

// readPosture lê o postureFile do operador dentro da sua pasta (os.Root), sem seguir caminho para fora dela.
func (rt *reonboardRuntime) readPosture() ([]byte, error) {
	p := filepath.Clean(rt.posture)
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return r.ReadFile(filepath.Base(p))
}

// enrollRiskWarning é o aviso de risco Alto quando o cadastro só com login e senha está ligado ("" no padrão, e-mail).
func enrollRiskWarning(enroll string) string {
	if enroll != reonboard.EnrollPassword {
		return ""
	}
	return "re-onboarding: AVISO risco Alto (ST-1111): enroll \"password\" ligado; login e senha da aplicação criam a " +
		"primeira passkey da conta sem código por e-mail, e quem tiver a senha roubada se cadastra antes do dono. O padrão " +
		"é enroll \"email\"; em paranoia vale sempre o código por e-mail."
}

// run relê a postura a cada minuto e aplica a retenção a cada hora.
func (rt *reonboardRuntime) run(ctx context.Context) {
	last := ""
	if rt.posture != "" {
		if raw, err := rt.readPosture(); err == nil {
			last = string(raw)
		}
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if rt.posture != "" {
			if err := rt.applyPosture(&last); err != nil {
				log.Printf("possessio-gate: %s", logSafe(err.Error()))
			}
		}
		if n++; n%60 == 0 {
			if _, err := rt.engine.Purge(); err != nil {
				log.Printf("possessio-gate: re-onboarding: retenção: %s", logSafe(err.Error()))
			}
		}
	}
}

// reonboardKey lê a chave de NAME_FILE (ou de NAME, só no laboratório).
func reonboardKey(lookup func(string) (string, bool), name string, lab bool) ([]byte, error) {
	v, _ := lookup(name)
	f, _ := lookup(name + "_FILE")
	switch {
	case f != "" && v != "":
		return nil, fmt.Errorf("%w: use %s ou %s_FILE, não os dois", errReonboard, name, name)
	case f != "":
		s, err := secretFile(f)
		if err != nil {
			return nil, fmt.Errorf("%w: %s_FILE: %v", errReonboard, name, err)
		}
		v = s
	case v != "" && !lab:
		return nil, fmt.Errorf("%w: %s só em arquivo fora do laboratório (%s_FILE)", errReonboard, name, name)
	}
	k, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(k) < 32 {
		return nil, fmt.Errorf("%w: %s precisa ser base64url sem padding com ao menos 32 bytes", errReonboard, name)
	}
	return k, nil
}

// secretFile lê um segredo curto de arquivo ("" sem caminho).
func secretFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(filepath.Clean(path)) // caminho do operador (segredo do Compose)
	if err != nil {
		return "", err
	}
	if len(b) > 4096 {
		return "", errors.New("grande demais")
	}
	return strings.TrimSpace(string(b)), nil
}

func caPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(filepath.Clean(path)) // caminho do operador
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		return nil, errors.New("sem certificado PEM")
	}
	return p, nil
}

// realClock é o relógio do motor; Sleep respeita o cancelamento do pedido.
type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// auditSink leva sinais, auditoria e alarmes do motor ao log de decisão encadeado (e ao SIEM pelo possessio-telemetry).
type auditSink struct{ log *gate.JSONDecisionLog }

func (s auditSink) Signal(e reonboard.Event) {
	s.log.Event(gate.Event{At: e.At, Kind: "reonboard.signal", Fields: map[string]string{"signal": string(e.Signal), "acct": e.Acct,
		"cred": e.Cred, "source": e.Source}})
}

func (s auditSink) Audit(kind string, fields map[string]string) {
	s.log.Event(gate.Event{At: time.Now(), Kind: "reonboard." + kind, Fields: fields})
}

func (s auditSink) Alarm(name string) {
	log.Printf("possessio-gate: re-onboarding: alarme %s", logSafe(name))
	s.log.Event(gate.Event{At: time.Now(), Kind: "reonboard.alarm", Fields: map[string]string{"alarm": name}})
}

// cfgReader lê o JSON da configuração guardando o primeiro erro de tipo ou membro desconhecido.
type cfgReader struct {
	m   map[string]any
	at  string
	err error
}

func (c *cfgReader) fail(k, msg string) {
	if c.err == nil {
		name := k
		if c.at != "" {
			name = c.at + "." + k
		}
		c.err = fmt.Errorf("%w: %s %s", errReonboard, name, msg)
	}
}

func (c *cfgReader) merge(o cfgReader) {
	if c.err == nil {
		c.err = o.err
	}
}

func (c *cfgReader) only(keys ...string) {
	for k := range c.m {
		found := false
		for _, x := range keys {
			found = found || x == k
		}
		if !found {
			c.fail(k, "é membro desconhecido")
		}
	}
}

func (c *cfgReader) str(k string) string {
	v, has := c.m[k]
	if !has || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		c.fail(k, "não é texto")
	}
	return s
}

func (c *cfgReader) boolean(k string) bool {
	v, has := c.m[k]
	if !has || v == nil {
		return false
	}
	b, ok := v.(bool)
	if !ok {
		c.fail(k, "não é verdadeiro/falso")
	}
	return b
}

func (c *cfgReader) integer(k string) int64 {
	v, has := c.m[k]
	if !has || v == nil {
		return 0
	}
	n, ok := v.(int64)
	if !ok || n < 0 {
		c.fail(k, "não é inteiro positivo")
	}
	return n
}

func (c *cfgReader) seconds(k string, def int64) time.Duration {
	n := c.integer(k)
	if n == 0 {
		n = def
	}
	if n > 120 {
		c.fail(k, "acima de 120 segundos")
	}
	return time.Duration(n) * time.Second
}

func (c *cfgReader) obj(k string) map[string]any {
	v, has := c.m[k]
	if !has || v == nil {
		return nil
	}
	o, ok := v.(map[string]any)
	if !ok {
		c.fail(k, "não é objeto")
	}
	return o
}

func (c *cfgReader) list(k string) []map[string]any {
	v, has := c.m[k]
	if !has || v == nil {
		return nil
	}
	l, ok := v.([]any)
	if !ok {
		c.fail(k, "não é lista")
		return nil
	}
	var out []map[string]any
	for _, x := range l {
		o, ok := x.(map[string]any)
		if !ok {
			c.fail(k, "tem item que não é objeto")
			return nil
		}
		out = append(out, o)
	}
	return out
}

func (c *cfgReader) strs(k string) []string {
	v, has := c.m[k]
	if !has || v == nil {
		return nil
	}
	l, ok := v.([]any)
	if !ok {
		c.fail(k, "não é lista")
		return nil
	}
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, ok := x.(string)
		if !ok {
			c.fail(k, "tem item que não é texto")
			return nil
		}
		out = append(out, s)
	}
	return out
}

// field lê {"name","format","fold","trim"}.
func (c *cfgReader) field(m map[string]any) reonboard.LoginField {
	if m == nil {
		return reonboard.LoginField{}
	}
	f := cfgReader{m: m, at: "field"}
	f.only("name", "format", "fold", "trim")
	out := reonboard.LoginField{Name: f.str("name"), Format: f.str("format"), Fold: f.boolean("fold"), Trim: f.boolean("trim")}
	c.merge(f)
	return out
}
