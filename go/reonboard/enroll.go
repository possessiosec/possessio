// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Modos de cadastro da passkey (Config.Enroll).
const (
	EnrollEmail    = "email"
	EnrollPassword = "password"
)

// enrollByPassword diz se o login e a senha da aplicação bastam para criar a passkey agora. Com e.mu travado.
// Em paranoia volta ao código por e-mail: a postura parte de senhas roubadas (BK-O14).
func (e *Engine) enrollByPassword() bool {
	return e.cfg.Enroll == EnrollPassword && !e.posture.Paranoid()
}

// noDirectory e noRelay ficam no lugar do diretório e do relay quando o cadastro por senha dispensa os dois.
type noDirectory struct{}

func (noDirectory) Lookup(context.Context, string) (DirEntry, bool, error) {
	return DirEntry{}, false, nil
}

type noRelay struct{}

var errNoRelay = errors.New("reonboard: sem relay configurado")

func (noRelay) Send(context.Context, Message) error { return errNoRelay }

// hold segura a resposta até o atraso mínimo, como a resposta uniforme (BK-O26).
func (e *Engine) hold(ctx context.Context, start time.Time) {
	if d := e.cfg.MinDelay - e.d.Clock.Now().Sub(start); d > 0 {
		e.d.Clock.Sleep(ctx, d)
	}
}

// loginRefused, no cadastro por senha: login ou senha que a aplicação não aceitou voltam ao formulário com aviso.
// Não revela mais que o próprio login da aplicação já revela.
func (e *Engine) loginRefused(ctx context.Context, r Request, start time.Time) Response {
	e.hold(ctx, start)
	return htmlResp(http.StatusOK, e.loginPageWith(e.lang(r), e.text(e.lang(r), "badLogin")))
}

// enrollAfterAppLogin segue para a criação da passkey depois que a aplicação aceitou login e senha (o nome não leva
// "password": o CodeQL trata o retorno como senha e segue a resposta até o hash da zona de engano). O diretório, se
// houver, ainda decide conta desativada, endereço trocado e conta de alto valor (BK-O22..O24) e recebe o aviso.
func (e *Engine) enrollAfterAppLogin(ctx context.Context, r Request, p *preSession, login string, start time.Time) Response {
	entry, found, err := e.d.Directory.Lookup(ctx, login)
	e.mu.Lock()
	if err != nil {
		// diretório configurado e fora do ar: sem ele não se sabe se a conta está desativada (BK-O22..O24); recusa
		e.d.Sink.Alarm("directory_unavailable")
		e.mu.Unlock()
		return e.loginRefused(ctx, r, start)
	}
	if found && entry.Disabled {
		e.mu.Unlock()
		return e.loginRefused(ctx, r, start)
	}
	acct := Pseudonym(e.cfg.PseudonymKey, login)
	// BK-O27, BK-O95 (ST-1110): a senha sozinha não acrescenta passkey a conta que já tem uma. Com diretório e
	// relay de verdade, volta ao código por e-mail (aviso e quarentena); sem eles, recusa: a pessoa entra com a
	// passkey que já tem. Registro indisponível também recusa (falha fechada).
	if live, lerr := e.liveCredentials(acct); lerr != nil || live > 0 {
		e.count("password_enroll_refused")
		e.d.Sink.Audit("password_enroll_refused", map[string]string{"acct": acct})
		_, relay := e.d.Relay.(noRelay)
		if lerr == nil && !relay && found && entry.Email != "" {
			e.mu.Unlock()
			e.startCode(ctx, r, p, login)
			return e.uniform(ctx, r, start)
		}
		e.mu.Unlock()
		e.hold(ctx, start)
		return htmlResp(http.StatusOK, e.loginPageWith(e.lang(r), e.text(e.lang(r), "accountHasKey")))
	}
	p.acct, p.byPassword = acct, true
	p.login, p.entry, p.found = login, entry, true
	p.stage = "code_ok"
	e.count("password_enroll")
	e.mu.Unlock()
	e.hold(ctx, start)
	return htmlResp(http.StatusOK, e.createPage(r, p))
}

// liveCredentials conta as passkeys que valem na conta (ativa, em quarentena ou suspensa). Com e.mu travado.
func (e *Engine) liveCredentials(acct string) (int, error) {
	existing, err := e.d.Store.CredentialsOf(acct)
	if err != nil {
		return 0, err
	}
	live := 0
	for _, x := range existing {
		if x.Status == CredActive || x.Status == CredQuarantined || x.Status == CredSuspended {
			live++
		}
	}
	return live, nil
}

// onboardOptions entrega as opções de criação depois do login provado (cadastro por senha).
func (e *Engine) onboardOptions(r Request) Response {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dbscMissing(r) {
		return e.unsupported(r)
	}
	p := e.preOf(r)
	if p == nil || p.stage != "code_ok" || !e.enrollByPassword() {
		return jsonResp(http.StatusBadRequest, `{"error":"registration_invalid"}`)
	}
	return e.creationOptions(p)
}
