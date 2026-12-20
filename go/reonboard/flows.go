// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Limites do onboarding (BK-O25).
var (
	limitStartsSource = []Window{{N: 20, Per: time.Hour}}
	limitStartsDBSC   = []Window{{N: 10, Per: time.Hour}}
	limitNewPasskeys  = Window{N: 2, Per: 24 * time.Hour}
	limitCodesDest    = []Window{{N: 3, Per: time.Hour}, {N: 10, Per: 24 * time.Hour}}
	limitRechallenge  = Window{N: 3, Per: time.Hour}
)

// ---- sessão de pré-autenticação do onboarding e da passkey ----

func (e *Engine) preOf(r Request) *preSession {
	id, ok := cookie(r.Header, CookiePre)
	if !ok {
		return nil
	}
	p := e.pre[id]
	if p == nil || e.d.Clock.Now().Sub(p.created) > preLifetime {
		delete(e.pre, id)
		return nil
	}
	// A sessão fica presa à primeira chave DBSC que aparecer; outra chave é outra sessão (BK-O30, BK-O40).
	if p.dbsc != "" && r.DBSC != p.dbsc {
		return nil
	}
	if p.dbsc == "" && r.DBSC != "" {
		p.dbsc = r.DBSC
	}
	return p
}

func (e *Engine) newPre(r Request, resp *Response) *preSession {
	p := &preSession{id: e.id(), dbsc: r.DBSC, created: e.d.Clock.Now()}
	e.pre[p.id] = p
	resp.Header.Add("Set-Cookie", setCookie(CookiePre, p.id, int(preLifetime/time.Second)))
	return p
}

// dbscRequired: em paranoia o fluxo exige DBSC desde a primeira página com formulário (BK-O72).
func (e *Engine) dbscMissing(r Request) bool { return e.strict() && r.DBSC == "" }

func (e *Engine) onboard(ctx context.Context, r Request) Response {
	switch {
	case r.Path == OnboardPrefix && r.Method == http.MethodGet:
		e.mu.Lock()
		defer e.mu.Unlock()
		l := e.lang(r)
		resp := htmlResp(http.StatusOK, e.checkingPage(l, OnboardPrefix+"/start"))
		e.newPre(r, &resp)
		resp.RegisterDBSC = true
		e.count("onboard_started")
		return resp
	case r.Path == OnboardPrefix+"/start" && r.Method == http.MethodGet:
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.dbscMissing(r) {
			return e.unsupported(r)
		}
		l := e.lang(r)
		resp := htmlResp(http.StatusOK, e.loginPage(l))
		if e.preOf(r) == nil {
			e.newPre(r, &resp)
		}
		return resp
	case r.Path == OnboardPrefix+"/login" && r.Method == http.MethodPost:
		return e.onboardLogin(ctx, r)
	case r.Path == OnboardPrefix+"/code" && r.Method == http.MethodPost:
		return e.onboardCode(r)
	case r.Path == OnboardPrefix+"/options" && r.Method == http.MethodPost:
		return e.onboardOptions(r)
	case r.Path == OnboardPrefix+"/register" && r.Method == http.MethodPost:
		return e.onboardRegister(ctx, r)
	case r.Path == OnboardPrefix+"/offer" && r.Method == http.MethodGet:
		return htmlResp(http.StatusOK, e.offerPage(r))
	case r.Path == OnboardPrefix+"/early" && r.Method == http.MethodPost:
		return e.onboardEarly(ctx, r)
	case r.Path == OnboardPrefix+"/recover" && r.Method == http.MethodPost:
		return e.onboardRecover(r)
	}
	return jsonResp(http.StatusNotFound, `{"error":"not_found"}`)
}

// uniform é a resposta do passo de credenciais: mesma em todo caso, com atraso mínimo (BK-O26).
func (e *Engine) uniform(ctx context.Context, r Request, start time.Time) Response {
	if d := e.cfg.MinDelay - e.d.Clock.Now().Sub(start); d > 0 {
		e.d.Clock.Sleep(ctx, d)
	} else if d < 0 {
		// Diretório, relay ou aplicação mais lentos que o piso: o tempo volta a distinguir os casos (ST-262).
		e.mu.Lock()
		e.count("uniform_floor_exceeded")
		e.mu.Unlock()
		e.d.Sink.Alarm("uniform_floor_exceeded")
	}
	return htmlResp(http.StatusOK, e.codePage(r))
}

func (e *Engine) onboardLogin(ctx context.Context, r Request) Response {
	start := e.d.Clock.Now()
	e.mu.Lock()
	if e.dbscMissing(r) {
		defer e.mu.Unlock()
		return e.unsupported(r)
	}
	p := e.preOf(r)
	src := TruncateSource(r.Source)
	okLimits := p != nil && e.limits.Take("src:"+src, start, limitStartsSource...) &&
		(r.DBSC == "" || e.limits.Take("dbsc:"+r.DBSC, start, limitStartsDBSC...))
	if p != nil && !okLimits {
		e.signal(S2, "", "", r.Source)
	}
	byPassword := e.enrollByPassword()
	e.mu.Unlock()
	fail := func() Response {
		if byPassword {
			return e.loginRefused(ctx, r, start)
		}
		return e.uniform(ctx, r, start)
	}
	if p == nil || !okLimits {
		return fail()
	}
	ctype, body := e.appLoginBody(r)
	login, err := e.cfg.LoginField.Extract(ctype, body, r.RawQuery)
	if err != nil {
		return fail()
	}
	// O gate encaminha as credenciais como o login da aplicação, sem cookie do navegador (BK-O21).
	fh := http.Header{}
	fh.Set("Content-Type", ctype)
	up, err := e.d.Upstream.Do(ctx, Request{Method: http.MethodPost, Path: e.cfg.LoginPath, Header: fh, Body: body, Source: r.Source})
	if err != nil {
		return fail()
	}
	appCookie, ok := e.sessionCookieSet(up)
	if !ok {
		return fail()
	}
	e.endAppSession(ctx, appCookie) // nenhum Set-Cookie da aplicação chega ao navegador
	if byPassword {
		return e.enrollAfterAppLogin(ctx, r, p, login, start)
	}
	e.startCode(ctx, r, p, login)
	return e.uniform(ctx, r, start)
}

// endAppSession encerra a sessão da aplicação pelo logout configurado.
func (e *Engine) endAppSession(ctx context.Context, appCookie string) {
	if e.cfg.LogoutPath == "" || appCookie == "" {
		return
	}
	h := http.Header{}
	h.Set("Cookie", e.cfg.SessionCookie+"="+appCookie)
	_, _ = e.d.Upstream.Do(ctx, Request{Method: http.MethodPost, Path: e.cfg.LogoutPath, Header: h})
}

// startCode consulta o diretório e manda o código ao endereço cadastrado (BK-O22, BK-O30, BK-O35).
func (e *Engine) startCode(ctx context.Context, r Request, p *preSession, login string) {
	entry, found, err := e.d.Directory.Lookup(ctx, login)
	e.mu.Lock()
	defer e.mu.Unlock()
	p.acct = Pseudonym(e.cfg.PseudonymKey, login)
	p.login, p.entry, p.found = login, entry, found && err == nil
	if err != nil || !found || entry.Disabled {
		if err != nil {
			e.d.Sink.Alarm("directory_unavailable")
		}
		return
	}
	if entry.Email == "" {
		_ = e.d.Store.PutReview(ReviewItem{ID: e.id(), Acct: p.acct, Reason: "no_address", Created: e.d.Clock.Now()})
		return
	}
	e.sendCode(ctx, r, p.id, p.dbsc, entry.Email, &p.stage)
}

// sendCode emite e envia um código; chamado com e.mu travado. O relay roda fora da trava.
func (e *Engine) sendCode(ctx context.Context, r Request, onboarding, jkt, to string, stage *string) {
	dest := HashID("dest", []byte(strings.ToLower(to)))
	now := e.d.Clock.Now()
	if !e.limits.Take(dest, now, limitCodesDest...) {
		e.count("code_limited")
		return
	}
	code, err := e.codes.Issue(onboarding, jkt)
	if err != nil {
		return
	}
	l := e.lang(r)
	subj, text := renderCode(l, e.cfg.AppName, e.cfg.OfficialAddress, code, e.cfg.Country(r.Source), now)
	e.mu.Unlock()
	err = e.d.Relay.Send(ctx, Message{To: to, Subject: subj, Text: text, Lang: l, Kind: "code"})
	e.mu.Lock()
	e.logDelivery(dest, to, "code", err == nil)
	if err != nil {
		e.d.Sink.Alarm("relay_failed")
		e.codes.End(onboarding) // relay fora: nenhuma matrícula conclui (BK-O34)
		return
	}
	e.count("code_sent")
	if stage != nil {
		*stage = "code_sent"
	}
}

func (e *Engine) logDelivery(dest, to, kind string, ok bool) {
	domain := ""
	if i := strings.LastIndexByte(to, '@'); i >= 0 {
		domain = strings.ToLower(to[i+1:])
	}
	st := "ok"
	if !ok {
		st = "failed"
	}
	e.delivery = append(e.delivery, dest+" "+domain+" "+kind+" "+st)
}

func formField(body []byte, name string) string {
	v, err := url.ParseQuery(string(body))
	if err != nil || len(v[name]) != 1 {
		return ""
	}
	return v[name][0]
}

func (e *Engine) onboardCode(r Request) Response {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dbscMissing(r) {
		return e.unsupported(r)
	}
	p := e.preOf(r)
	if p == nil || p.stage != "code_sent" {
		return jsonResp(http.StatusBadRequest, `{"error":"code_invalid"}`)
	}
	switch e.codes.Verify(p.id, p.dbsc, formField(r.Body, "code")) {
	case CodeOK:
	case CodeEnded:
		delete(e.pre, p.id)
		return jsonResp(http.StatusBadRequest, `{"error":"onboarding_ended"}`)
	default:
		return jsonResp(http.StatusBadRequest, `{"error":"code_invalid"}`)
	}
	e.count("code_verified")
	p.stage = "code_ok"
	return e.creationOptions(p)
}

func (e *Engine) creationOptions(p *preSession) Response {
	p.challenge = e.random(32)
	p.userHandle = e.random(16)
	b64 := base64.RawURLEncoding.EncodeToString
	return jsonResp(http.StatusOK, `{"publicKey":{"rp":{"id":"`+jsonEsc(e.rp.RPID)+`","name":"`+jsonEsc(e.cfg.AppName)+`"},"user":{"id":"`+b64(p.userHandle)+
		`","name":"account","displayName":"account"},"challenge":"`+b64(p.challenge)+`","pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-8},{"type":"public-key","alg":-257}],`+
		`"authenticatorSelection":{"residentKey":"required","userVerification":"required"},"attestation":"none","timeout":300000}}`)
}

func jsonEsc(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == '<' || r == '>' || r == '&':
			b.WriteString(`\u00`)
			b.WriteByte("0123456789abcdef"[r>>4])
			b.WriteByte("0123456789abcdef"[r&15])
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ceremony lê a resposta WebAuthn do navegador (PublicKeyCredential.toJSON) pelo parser estrito.
type ceremony struct {
	rawID, cdj, att, ad, sig []byte
}

func parseCeremony(body []byte, create bool) (ceremony, bool) {
	obj, err := jsonstrict.ParseObject(string(body))
	if err != nil {
		return ceremony{}, false
	}
	resp, ok := obj["response"].(map[string]any)
	if !ok || obj["type"] != "public-key" {
		return ceremony{}, false
	}
	dec := func(m map[string]any, k string) []byte {
		s, ok := m[k].(string)
		if !ok {
			return nil
		}
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil
		}
		return b
	}
	c := ceremony{rawID: dec(obj, "rawId"), cdj: dec(resp, "clientDataJSON")}
	if id, _ := obj["id"].(string); id != base64.RawURLEncoding.EncodeToString(c.rawID) {
		return ceremony{}, false
	}
	if create {
		c.att = dec(resp, "attestationObject")
		return c, c.rawID != nil && c.cdj != nil && c.att != nil
	}
	c.ad, c.sig = dec(resp, "authenticatorData"), dec(resp, "signature")
	return c, c.rawID != nil && c.cdj != nil && c.ad != nil && c.sig != nil
}

func (e *Engine) onboardRegister(ctx context.Context, r Request) Response {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dbscMissing(r) {
		return e.unsupported(r)
	}
	p := e.preOf(r)
	if p == nil || p.stage != "code_ok" || p.challenge == nil {
		return jsonResp(http.StatusBadRequest, `{"error":"registration_invalid"}`)
	}
	c, ok := parseCeremony(r.Body, true)
	if !ok {
		return jsonResp(http.StatusBadRequest, `{"error":"registration_invalid"}`)
	}
	cred, err := e.rp.VerifyRegistration(p.challenge, c.rawID, c.cdj, c.att)
	p.challenge = nil
	if err != nil {
		return jsonResp(http.StatusBadRequest, `{"error":"registration_invalid"}`)
	}
	now := e.d.Clock.Now()
	h := HashID("cred", cred.ID)
	if _, exists, _ := e.d.Store.Credential(h); exists {
		return jsonResp(http.StatusBadRequest, `{"error":"registration_invalid"}`)
	}
	live, err := e.liveCredentials(p.acct)
	if err != nil {
		return jsonResp(http.StatusServiceUnavailable, `{"error":"registry_unavailable"}`)
	}
	status, reason := CredActive, ""
	limitOK := e.limits.Take("newpk:"+p.acct, now, limitNewPasskeys)
	epochRef := now.Add(-DefaultLookback)
	if e.posture.Paranoid() {
		epochRef = e.posture.EpochStart
	}
	switch {
	case p.byPassword && live > 0:
		// BK-O95: outra passkey nasceu na conta entre o login por senha e o registro; a senha sozinha não basta
		status, reason = CredHeld, "password_existing"
	case !limitOK:
		status, reason = CredHeld, "limit"
		e.signal(S2, p.acct, h, r.Source)
	case live >= e.policy.passkeyCap():
		status, reason = CredHeld, "cap"
	case !p.entry.ChangedAt.IsZero() && p.entry.ChangedAt.After(epochRef):
		status, reason = CredHeld, "address_changed"
	case p.entry.HighValue && e.posture.Paranoid() && live == 0:
		status, reason = CredHeld, "high_value"
	case live > 0 || p.quarantine:
		status = CredQuarantined
	}
	// BK-O14: matrícula feita já com a paranoia ativa passou pelo fluxo da postura; a feita entre
	// epoch_start e a ativação é reverificada no próximo uso.
	rec := CredentialRecord{Hash: h, Acct: p.acct, Key: cred, Status: status, Created: now, EpochVerified: e.posture.Paranoid()}
	if err := e.d.Store.PutCredential(rec); err != nil {
		return jsonResp(http.StatusServiceUnavailable, `{"error":"registry_unavailable"}`)
	}
	edge := EdgeActive
	if status == CredHeld {
		edge = EdgePending
		_ = e.d.Store.PutReview(ReviewItem{ID: e.id(), Cred: h, Acct: p.acct, Reason: reason, Created: now})
		e.count("enrollment_held")
	} else {
		e.count("passkey_created")
	}
	_ = e.d.Store.PutEdge(Edge{Cred: h, Acct: p.acct, Status: edge, First: now, LastSeen: now})
	e.notice(ctx, r, p.entry, reason == "address_changed")
	delete(e.pre, p.id)
	if status == CredHeld {
		return jsonResp(http.StatusOK, `{"status":"held"}`)
	}
	return jsonResp(http.StatusOK, `{"status":"`+status+`"}`)
}

// notice avisa o endereço cadastrado (e o anterior, se mudou) (BK-O23, BK-O31). Chamado com e.mu travado.
func (e *Engine) notice(ctx context.Context, r Request, entry DirEntry, previous bool) {
	to := []string{entry.Email}
	if previous && entry.PreviousEmail != "" {
		to = append(to, entry.PreviousEmail)
	}
	report := strings.ToUpper(e.id()[:10])
	l := e.lang(r)
	subj, text := renderNotice(l, e.cfg.AppName, report, e.cfg.Country(r.Source), e.d.Clock.Now())
	for _, addr := range to {
		if addr == "" {
			continue
		}
		e.mu.Unlock()
		err := e.d.Relay.Send(ctx, Message{To: addr, Subject: subj, Text: text, Lang: l, Kind: "notice"})
		e.mu.Lock()
		e.logDelivery(HashID("dest", []byte(strings.ToLower(addr))), addr, "notice", err == nil)
	}
	e.d.Sink.Audit("passkey_notice", map[string]string{"report": report})
}

// onboardEarly é o cadastro antecipado em normal, depois do login legado neste navegador (BK-O20).
func (e *Engine) onboardEarly(ctx context.Context, r Request) Response {
	start := e.d.Clock.Now()
	e.mu.Lock()
	app, ok := cookie(r.Header, e.cfg.SessionCookie)
	var off *earlyOffer
	if ok {
		off = e.early[HashID("app", []byte(app))]
	}
	if off == nil || start.After(off.expires) {
		e.mu.Unlock()
		return e.uniform(ctx, r, start)
	}
	delete(e.early, HashID("app", []byte(app)))
	resp := Response{Header: http.Header{}}
	p := e.newPre(r, &resp)
	if e.enrollByPassword() {
		// a senha acabou de ser provada neste navegador pelo login da própria aplicação: segue direto para a criação
		p.next = off.next
		e.mu.Unlock()
		out := e.enrollAfterAppLogin(ctx, r, p, off.login, start)
		out.Header["Set-Cookie"] = append(resp.Header["Set-Cookie"], out.Header["Set-Cookie"]...)
		return out
	}
	e.mu.Unlock()
	e.startCode(ctx, r, p, off.login)
	u := e.uniform(ctx, r, start)
	u.Header["Set-Cookie"] = resp.Header["Set-Cookie"]
	return u
}

// ---- passkey: asserção, reverificação e vínculo pendente ----

func (e *Engine) passkey(ctx context.Context, r Request) Response {
	e.mu.Lock()
	defer e.mu.Unlock()
	// A primeira página só inicia o registro do DBSC e não tem formulário; dali em diante, em paranoia,
	// sem DBSC é a página de navegador não suportado (BK-O71, BK-O72).
	if r.Path == PasskeyPrefix && r.Method == http.MethodGet && r.DBSC == "" {
		l := e.lang(r)
		resp := htmlResp(http.StatusOK, e.checkingPage(l, PasskeyPrefix+"/start"))
		if e.preOf(r) == nil {
			e.newPre(r, &resp)
		}
		resp.RegisterDBSC = true
		return resp
	}
	if e.dbscMissing(r) {
		return e.unsupported(r)
	}
	switch {
	case (r.Path == PasskeyPrefix || r.Path == PasskeyPrefix+"/start") && r.Method == http.MethodGet:
		resp := htmlResp(http.StatusOK, e.signInPage(r))
		if e.preOf(r) == nil {
			e.newPre(r, &resp)
		}
		return resp
	case r.Path == PasskeyPrefix+"/options" && r.Method == http.MethodPost:
		resp := jsonResp(http.StatusOK, "")
		p := e.preOf(r)
		if p == nil {
			p = e.newPre(r, &resp)
		}
		p.challenge = e.random(32)
		resp.Body = []byte(`{"publicKey":{"rpId":"` + jsonEsc(e.rp.RPID) + `","challenge":"` + base64.RawURLEncoding.EncodeToString(p.challenge) +
			`","userVerification":"required","allowCredentials":[],"timeout":300000}}`)
		return resp
	case r.Path == PasskeyPrefix+"/verify" && r.Method == http.MethodPost:
		return e.passkeyVerify(r)
	case r.Path == PasskeyPrefix+"/reverify" && r.Method == http.MethodPost:
		return e.passkeyReverify(ctx, r)
	case r.Path == PasskeyPrefix+"/code" && r.Method == http.MethodPost:
		return e.passkeyCode(r)
	case r.Path == PasskeyPrefix+"/link" && r.Method == http.MethodPost:
		return e.passkeyLink(r)
	}
	return jsonResp(http.StatusNotFound, `{"error":"not_found"}`)
}

func (e *Engine) passkeyVerify(r Request) Response {
	p := e.preOf(r)
	bad := jsonResp(http.StatusBadRequest, `{"error":"assertion_invalid"}`)
	if p == nil || p.challenge == nil {
		return bad
	}
	ch := p.challenge
	p.challenge = nil
	c, ok := parseCeremony(r.Body, false)
	if !ok {
		return bad
	}
	h := HashID("cred", c.rawID)
	rec, found, err := e.d.Store.Credential(h)
	if err != nil {
		return jsonResp(http.StatusServiceUnavailable, `{"error":"registry_unavailable"}`)
	}
	if !found {
		return bad
	}
	a, err := e.rp.VerifyAssertion(ch, rec.Key, c.cdj, c.ad, c.sig)
	if err != nil {
		return bad
	}
	if rec.Status == CredHeld {
		return jsonResp(http.StatusForbidden, `{"error":"held_for_review"}`)
	}
	now := e.d.Clock.Now()
	kind := ""
	switch {
	case rec.Status == CredSuspended:
		kind = "suspended"
	case a.Flags.BE != rec.Key.Flags.BE || a.Flags.BS != rec.Key.Flags.BS:
		kind = "flags"
		e.signal(S7, rec.Acct, h, r.Source)
	case e.posture.Paranoid() && rec.Created.After(e.posture.EpochStart) && !rec.EpochVerified:
		kind = "epoch"
	case e.acct(rec.Acct).needCode:
		kind = "rechallenge"
	}
	if kind != "" {
		p.verifyCred, p.verifyAcct, p.verifyFlag, p.verifyCnt, p.verifyKind = h, rec.Acct, a.Flags, a.SignCount, kind
		e.count("reverify_" + kind)
		return jsonResp(http.StatusOK, `{"next":"reverify"}`)
	}
	rec.Key.SignCount = a.SignCount
	_ = e.d.Store.PutCredential(rec)
	return e.openSession(r, p, rec, now)
}

func (e *Engine) openSession(r Request, p *preSession, rec CredentialRecord, now time.Time) Response {
	native := ""
	if r.Device && strings.HasPrefix(r.DeviceKey, "dpop:") {
		native = r.DeviceKey
	}
	// BK-O57: com o aparelho preso, a sessão de passkey só abre com a chave do aparelho (DBSC ou DPoP).
	if e.locked() && r.DBSC == "" && native == "" {
		return e.unsupported(r)
	}
	s := &pkSession{id: e.id(), cred: rec.Hash, acct: rec.Acct, dbsc: r.DBSC, native: native, created: now, lastSeen: now, apps: map[string]bool{}}
	if dev := deviceKey(s); dev != "" {
		// BK-O59: o aparelho fica associado à passkey que provou; aparelho novo de uma passkey antiga gera aviso ao dono
		// no primeiro login legado (decisão A)
		if _, isNew := e.linkDevice(DeviceID(dev), rec.Hash, now); isNew && now.Sub(rec.Created) > newDeviceGrace {
			s.newDevice = true
		}
	}
	e.pk[s.id] = s
	delete(e.pre, p.id)
	e.acct(rec.Acct).needCode = false
	resp := jsonResp(http.StatusOK, `{"status":"ok"}`)
	resp.Header.Add("Set-Cookie", setCookie(CookiePK, s.id, 0))
	e.count("passkey_login")
	return resp
}

// passkeyReverify: a pessoa digita o login; se o pseudônimo bate com a conta da credencial, o código vai
// ao endereço do diretório. A resposta é a mesma em todo caso (BK-O26).
func (e *Engine) passkeyReverify(ctx context.Context, r Request) Response {
	p := e.preOf(r)
	ok := jsonResp(http.StatusOK, `{"next":"code"}`)
	if p == nil || p.verifyCred == "" {
		return ok
	}
	login, err := e.cfg.LoginField.Extract(r.Header.Get("Content-Type"), r.Body, "")
	if err != nil || Pseudonym(e.cfg.PseudonymKey, login) != p.verifyAcct {
		return ok
	}
	e.mu.Unlock()
	entry, found, err := e.d.Directory.Lookup(ctx, login)
	e.mu.Lock()
	if err != nil || !found || entry.Disabled || entry.Email == "" {
		return ok
	}
	e.sendCode(ctx, r, "verify:"+p.id, p.dbsc, entry.Email, nil)
	return ok
}

func (e *Engine) passkeyCode(r Request) Response {
	p := e.preOf(r)
	if p == nil || p.verifyCred == "" {
		return jsonResp(http.StatusBadRequest, `{"error":"code_invalid"}`)
	}
	switch e.codes.Verify("verify:"+p.id, p.dbsc, formField(r.Body, "code")) {
	case CodeOK:
	case CodeEnded:
		delete(e.pre, p.id)
		return jsonResp(http.StatusBadRequest, `{"error":"onboarding_ended"}`)
	default:
		return jsonResp(http.StatusBadRequest, `{"error":"code_invalid"}`)
	}
	rec, found, err := e.d.Store.Credential(p.verifyCred)
	if err != nil || !found || rec.Status == CredHeld {
		return jsonResp(http.StatusBadRequest, `{"error":"code_invalid"}`)
	}
	if rec.Status == CredSuspended {
		rec.Status = CredActive
		edges, _ := e.d.Store.Edges(rec.Hash)
		for _, ed := range edges {
			if ed.Acct == rec.Acct && ed.Status == EdgeSuspended {
				ed.Status = EdgeActive
				_ = e.d.Store.PutEdge(ed)
			}
		}
	}
	rec.EpochVerified = true
	rec.Key.Flags.BE, rec.Key.Flags.BS = p.verifyFlag.BE, p.verifyFlag.BS
	rec.Key.SignCount = p.verifyCnt
	_ = e.d.Store.PutCredential(rec)
	e.count("reverified")
	if r.DBSC != "" {
		// BK-O66: passkey da conta + código do e-mail da conta, nesta chave DBSC: o dono provou o aparelho, que sai do engano.
		if d := e.diverted[dbscKey(r.DBSC)]; d != nil {
			delete(e.diverted, dbscKey(r.DBSC))
			e.d.Sink.Audit("device_released", map[string]string{"divert": d.id, "operator": "reverify", "acct": rec.Acct})
		}
	}
	return e.openSession(r, p, rec, e.d.Clock.Now())
}

// passkeyLink confirma a aresta pendente com o código da outra conta (BK-O52).
func (e *Engine) passkeyLink(r Request) Response {
	s, _ := e.session(r)
	if s == nil || s.linkPending == "" {
		return jsonResp(http.StatusBadRequest, `{"error":"code_invalid"}`)
	}
	if e.codes.Verify("link:"+s.id, s.dbsc, formField(r.Body, "code")) != CodeOK {
		return jsonResp(http.StatusBadRequest, `{"error":"code_invalid"}`)
	}
	now := e.d.Clock.Now()
	// o código do e-mail da conta confirma a conta para esta passkey e este aparelho (BK-O52, BK-O68)
	ed := Edge{Cred: s.cred, Acct: s.linkPending, First: now}
	if edges, err := e.d.Store.Edges(s.cred); err == nil {
		for _, x := range edges {
			if x.Acct == s.linkPending {
				ed = x
			}
		}
	}
	ed.Status, ed.LastSeen, ed.Confirmed = EdgeActive, now, now
	_ = e.d.Store.PutEdge(ed)
	if dev := deviceKey(s); dev != "" {
		l := DeviceLink{Device: DeviceID(dev), Cred: s.cred, Acct: s.linkPending, First: now}
		if links, err := e.d.Store.DeviceLinks(l.Device); err == nil {
			for _, x := range links {
				if x.Acct == s.linkPending {
					l = x
				}
			}
		}
		l.LastSeen, l.Confirmed = now, now
		_ = e.d.Store.PutDeviceLink(l)
	}
	e.d.Sink.Audit("account_confirmed", map[string]string{"cred": s.cred, "acct": s.linkPending})
	s.linkPending, s.linkLogin = "", ""
	return jsonResp(http.StatusOK, `{"status":"linked"}`)
}

// ---- sessão da passkey e rotas da aplicação ----

// session devolve a sessão de passkey válida e se houve troca de chave DBSC (S6). Com e.mu travado.
func (e *Engine) session(r Request) (*pkSession, bool) {
	id, ok := cookie(r.Header, CookiePK)
	if !ok {
		return nil, false
	}
	s := e.pk[id]
	if s == nil {
		return nil, false
	}
	now := e.d.Clock.Now()
	idle, abs := pkIdleBare, pkAbsBare
	if s.dbsc != "" {
		idle, abs = pkIdleDBSC, pkAbsDBSC
	}
	if now.Sub(s.lastSeen) > idle || now.Sub(s.created) > abs {
		e.endSession(s)
		return nil, false
	}
	if s.dbsc != "" && r.DBSC != s.dbsc {
		return nil, true
	}
	s.lastSeen = now
	return s, false
}

func (e *Engine) endSession(s *pkSession) {
	delete(e.pk, s.id)
	for h := range s.apps {
		delete(e.links, h)
	}
}

func (e *Engine) acct(a string) *acctState {
	st := e.accts[a]
	if st == nil {
		st = &acctState{}
		e.accts[a] = st
	}
	return st
}

// signal registra o sinal e aplica a ação padrão (BK-O60..O62). Com e.mu travado.
func (e *Engine) signal(sig Signal, acct, cred, source string) {
	now := e.d.Clock.Now()
	e.d.Sink.Signal(Event{Signal: sig, Acct: acct, Cred: cred, Source: TruncateSource(source), At: now})
	e.count("signal_" + string(sig))
	if sig == S8 {
		e.d.Sink.Alarm("gate_bypassed")
		return
	}
	if acct == "" {
		return
	}
	st := e.acct(acct)
	// Segundo sinal em 24 h também pede código (BK-O61).
	if !st.lastSignal.IsZero() && now.Sub(st.lastSignal) < 24*time.Hour {
		st.needCode = true
	}
	st.lastSignal = now
	// Ações por conta com teto, para não prender a vítima num laço de desafios (BK-O62).
	kept := st.rechallenge[:0]
	for _, t := range st.rechallenge {
		if now.Sub(t) < limitRechallenge.Per {
			kept = append(kept, t)
		}
	}
	st.rechallenge = kept
	if len(kept) >= limitRechallenge.N {
		e.d.Sink.Alarm("rechallenge_capped")
		return
	}
	st.rechallenge = append(st.rechallenge, now)
	for _, s := range e.pk {
		if s.acct == acct {
			e.endSession(s)
		}
	}
	e.count("rechallenge")
}

// Report recebe um sinal de outro módulo (guard, Coraza, deceive, sensor): S5 ou S8.
func (e *Engine) Report(sig Signal, acct, source string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.signal(sig, acct, "", source)
}

// ReportSession é o Report para quem só vê o pedido (o gate, com o desafio anti-robô): o sinal vai à conta da
// sessão de passkey do cookie __Host-pk, se houver uma. Sem sessão, nada acontece.
func (e *Engine) ReportSession(sig Signal, h http.Header, source string) {
	e.ReportSessionDevice(sig, h, "", source)
}

// ReportSessionDevice é o ReportSession com a chave DBSC provada no pedido (dbsc "" sem prova). Além do sinal, o
// aparelho vai para o engano (BK-O64, BK-O65): a sessão de passkey do cookie e, se o pedido provou a mesma chave DBSC
// da sessão, a chave. Uma chave diferente da sessão não é marcada aqui: o próximo pedido dela é S6.
func (e *Engine) ReportSessionDevice(sig Signal, h http.Header, dbsc, source string) {
	id, ok := cookie(h, CookiePK)
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.pk[id]
	if s == nil {
		return
	}
	keys := []string{pkKey(s.id)}
	if dbsc != "" && dbsc == s.dbsc {
		keys = append(keys, dbscKey(dbsc))
	}
	e.signal(sig, s.acct, s.cred, source)
	e.markDivert(sig, s.acct, keys...)
}

func (e *Engine) legacyLogin(ctx context.Context, r Request, field LoginField) Response {
	e.mu.Lock()
	paranoid := e.posture.Paranoid()
	s, swapped := e.session(r)
	if swapped {
		return e.dbscSwapped(ctx, r)
	}
	if s == nil {
		e.mu.Unlock()
		if paranoid {
			return e.needPasskey(r) // BK-O41
		}
		return e.legacyLoginBare(ctx, r, field)
	}
	if e.locked() && deviceKey(s) == "" {
		// a regra do aparelho ligou depois desta sessão abrir sem DBSC: volta à passkey, que agora exige DBSC
		e.endSession(s)
		e.mu.Unlock()
		return e.needPasskey(r)
	}
	login, err := field.Extract(r.Header.Get("Content-Type"), r.Body, r.RawQuery)
	if err != nil {
		e.mu.Unlock()
		return jsonResp(http.StatusBadRequest, `{"error":"ambiguous_login"}`)
	}
	acct := Pseudonym(e.cfg.PseudonymKey, login)
	edges, err := e.d.Store.Edges(s.cred)
	if err != nil {
		e.mu.Unlock()
		return jsonResp(http.StatusServiceUnavailable, `{"error":"registry_unavailable"}`)
	}
	pol := e.policy.Effective(paranoid)
	enforce := paranoid || pol.mode() == ModeEnforce || e.locked()
	dev := deviceKey(s)
	rr := e.reach(s, dev, acct, edges, e.d.Clock.Now())
	decision := rr.decision
	if rr.grant != nil && rr.grant.Role == RoleOperator && e.d.Clock.Now().Sub(s.created) > operatorStep {
		// BK-O67: exceção por função só com passkey recente (step-up)
		e.count("operator_stepup")
		e.mu.Unlock()
		return e.needPasskey(r)
	}
	if decision != LinkAllowed {
		e.d.Sink.Audit("account_refused", map[string]string{"cred": s.cred, "acct": acct, "device": DeviceID(dev), "reason": rr.reason})
	}
	switch decision {
	case LinkViolation:
		e.count("policy_violation")
		if enforce {
			// BK-O62 + BK-O64: suspende a credencial e avisa como antes, e o aparelho vai para o engano: a resposta
			// deste login, e as seguintes, vêm da zona, sem mostrar que foi visto.
			sid, dbsc, owner := s.id, s.dbsc, s.acct
			e.suspend(s, acct, r.Source)
			id := e.markDivert(S1, owner, pkKey(sid), dbscKey(dbsc))
			e.mu.Unlock()
			return diverted(id, S1, jsonResp(http.StatusForbidden, `{"error":"policy_violation"}`))
		}
	case LinkPending:
		if enforce {
			s.linkPending, s.linkLogin = acct, login
			sid, dbsc := s.id, s.dbsc
			e.mu.Unlock()
			entry, found, err := e.d.Directory.Lookup(ctx, login)
			e.mu.Lock()
			if err == nil && found && !entry.Disabled && entry.Email != "" {
				e.sendCode(ctx, r, "link:"+sid, dbsc, entry.Email, nil)
			}
			e.mu.Unlock()
			if navigation(r) {
				return htmlResp(http.StatusForbidden, e.linkPage(r))
			}
			return jsonResp(http.StatusForbidden, `{"error":"link_pending"}`)
		}
	}
	e.mu.Unlock()
	resp := e.forwardNow(ctx, r)
	e.mu.Lock()
	defer e.mu.Unlock()
	app, ok := e.sessionCookieSet(resp)
	if !ok {
		s.failed++
		if s.failed > 3 { // S4: tentativas de senha numa sessão de passkey; o aparelho vai para o engano (BK-O64)
			e.signal(S4, s.acct, s.cred, r.Source)
			e.markDivert(S4, s.acct, pkKey(s.id), dbscKey(s.dbsc))
			e.endSession(s)
		}
		return resp
	}
	h := HashID("app", []byte(app))
	e.links[h] = &appLink{pk: s.id, cred: s.cred, acct: acct}
	e.bound[h] = true
	s.apps[h] = true
	s.failed = 0
	// BK-O67: o login bem-sucedido grava a conta no conjunto (da passkey pela liberação, do aparelho sempre)
	if e.recordAccess(s, dev, acct, edges, rr.grant, e.d.Clock.Now()) && s.newDevice {
		s.newDevice = false
		e.deviceNotice(ctx, r, login)
	}
	return resp
}

// deviceNotice avisa o e-mail da conta de que um aparelho novo entrou com a passkey (decisão A, BK-O59). Com e.mu.
func (e *Engine) deviceNotice(ctx context.Context, r Request, login string) {
	e.mu.Unlock()
	entry, found, err := e.d.Directory.Lookup(ctx, login)
	e.mu.Lock()
	if err != nil || !found || entry.Disabled || entry.Email == "" {
		return
	}
	report := strings.ToUpper(e.id()[:10])
	l := e.lang(r)
	subj, text := renderDeviceNotice(l, e.cfg.AppName, report, e.cfg.Country(r.Source), e.d.Clock.Now())
	e.mu.Unlock()
	err = e.d.Relay.Send(ctx, Message{To: entry.Email, Subject: subj, Text: text, Lang: l, Kind: "device_notice"})
	e.mu.Lock()
	e.logDelivery(HashID("dest", []byte(strings.ToLower(entry.Email))), entry.Email, "device_notice", err == nil)
	e.d.Sink.Audit("device_notice", map[string]string{"report": report})
}

// suspend aplica o S1: recusa, suspende só a credencial que errou e avisa a conta dela (BK-O62). Com e.mu.
func (e *Engine) suspend(s *pkSession, target, source string) {
	rec, found, _ := e.d.Store.Credential(s.cred)
	if found {
		rec.Status = CredSuspended
		_ = e.d.Store.PutCredential(rec)
	}
	edges, _ := e.d.Store.Edges(s.cred)
	for _, ed := range edges {
		if ed.Status == EdgeActive {
			ed.Status = EdgeSuspended
			_ = e.d.Store.PutEdge(ed)
		}
	}
	e.d.Sink.Signal(Event{Signal: S1, Acct: s.acct, Cred: s.cred, Source: TruncateSource(source), At: e.d.Clock.Now()})
	e.count("signal_S1")
	e.d.Sink.Audit("credential_suspended", map[string]string{"cred": s.cred, "acct": s.acct, "target": target})
	e.endSession(s)
}

// legacyLoginBare: login em normal sem sessão de passkey; no sucesso oferece a passkey (BK-O20).
func (e *Engine) legacyLoginBare(ctx context.Context, r Request, field LoginField) Response {
	login, lerr := field.Extract(r.Header.Get("Content-Type"), r.Body, r.RawQuery)
	resp := e.forwardNow(ctx, r)
	if lerr != nil || e.cfg.NoEarly {
		return resp
	}
	app, ok := e.sessionCookieSet(resp)
	if !ok {
		return resp
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	acct := Pseudonym(e.cfg.PseudonymKey, login)
	now := e.d.Clock.Now()
	if last, seen := e.offers[acct]; seen && now.Sub(last) < offerEvery {
		return resp
	}
	if creds, _ := e.d.Store.CredentialsOf(acct); len(creds) > 0 {
		return resp
	}
	e.offers[acct] = now
	next := resp.Header.Get("Location")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	e.early[HashID("app", []byte(app))] = &earlyOffer{acct: acct, login: login, next: next, expires: now.Add(10 * time.Minute)}
	resp.Status = http.StatusSeeOther
	resp.Header.Set("Location", OnboardPrefix+"/offer")
	e.count("early_offered")
	return resp
}

// dbscSwapped: outra chave DBSC na sessão da passkey (S6) encerra a sessão e a da aplicação. e.mu travado.
func (e *Engine) dbscSwapped(ctx context.Context, r Request) Response {
	id, _ := cookie(r.Header, CookiePK)
	s := e.pk[id]
	divertID := ""
	if s != nil {
		e.signal(S6, s.acct, s.cred, r.Source)
		// BK-O64: a chave nova é a do aparelho que trouxe o cookie de outro; a do dono não é desviada.
		if r.DBSC != "" && r.DBSC != s.dbsc {
			divertID = e.markDivert(S6, s.acct, dbscKey(r.DBSC), pkKey(s.id))
		}
		e.endSession(s)
	}
	e.mu.Unlock()
	if app, ok := cookie(r.Header, e.cfg.SessionCookie); ok {
		e.endAppSession(ctx, app)
	}
	resp := e.needPasskey(r)
	resp.EndDBSC = true
	resp.Header.Add("Set-Cookie", setCookie(e.cfg.SessionCookie, "", -1))
	resp.Header.Add("Set-Cookie", setCookie(CookiePK, "", -1))
	if divertID != "" {
		return diverted(divertID, S6, resp)
	}
	return resp
}

func (e *Engine) legacyLogout(ctx context.Context, r Request) Response {
	e.mu.Lock()
	if s, _ := e.session(r); s != nil {
		e.endSession(s)
	}
	if app, ok := cookie(r.Header, e.cfg.SessionCookie); ok {
		h := HashID("app", []byte(app))
		if l := e.links[h]; l != nil {
			if s := e.pk[l.pk]; s != nil {
				e.endSession(s)
			}
		}
		delete(e.links, h)
	}
	e.mu.Unlock()
	resp := e.forwardNow(ctx, r)
	resp.EndDBSC = true // BK-O45
	resp.Header.Add("Set-Cookie", setCookie(CookiePK, "", -1))
	return resp
}

// protected decide uma rota protegida (BK-O41, BK-O44, BK-O46, BK-O70).
func (e *Engine) protected(ctx context.Context, r Request) Response {
	if r.Device {
		return e.forward(ctx, r) // BK-O74: o aparelho nativo já provou DPoP + cadastro
	}
	e.mu.Lock()
	paranoid := e.posture.Paranoid()
	mode := e.posture.RouteMode(r.Mode, false)
	if mode == "" {
		mode = ModeEnforce
	}
	s, swapped := e.session(r)
	if swapped {
		return e.dbscSwapped(ctx, r)
	}
	app, hasApp := cookie(r.Header, e.cfg.SessionCookie)
	h := ""
	if hasApp {
		h = HashID("app", []byte(app))
	}
	link := e.links[h]
	refuse := false
	switch {
	case hasApp && link != nil && (s == nil || link.pk != s.id):
		refuse = true // cookie preso fora da sua sessão de passkey: S3
	case hasApp && link == nil && e.bound[h]:
		refuse = true // já preso, sessão encerrada: anti-downgrade em qualquer modo (BK-O46, BK-X3)
	case paranoid && s == nil:
		refuse = true
	case paranoid && hasApp && link == nil:
		refuse = true // sessão legada sem passkey depois da ativação (BK-O14)
	}
	antiDowngrade := hasApp && (link != nil || e.bound[h])
	if refuse && (mode == ModeEnforce || antiDowngrade) {
		var acct, divertID string
		if link != nil {
			acct = link.acct
			owner := ""
			if ls := e.pk[link.pk]; ls != nil {
				owner = ls.dbsc
				e.endSession(ls)
			}
			e.signal(S3, acct, link.cred, r.Source)
			// BK-O64: só o que é do aparelho que trouxe o cookie vai para o engano: a chave DBSC dele, se não é a do
			// dono, e a sessão de passkey dele, se tem uma. Sem nada próprio dele, fica a recusa de sempre.
			var keys []string
			if r.DBSC != "" && r.DBSC != owner {
				keys = append(keys, dbscKey(r.DBSC))
			}
			if s != nil && s.id != link.pk {
				keys = append(keys, pkKey(s.id))
				e.endSession(s)
			}
			if len(keys) > 0 {
				divertID = e.markDivert(S3, acct, keys...)
			}
			delete(e.links, h)
		}
		e.mu.Unlock()
		if hasApp && (link != nil || paranoid || e.bound[h]) {
			e.endAppSession(ctx, app)
		}
		resp := e.needPasskey(r)
		if hasApp {
			resp.Header.Add("Set-Cookie", setCookie(e.cfg.SessionCookie, "", -1))
		}
		if divertID != "" {
			return diverted(divertID, S3, resp)
		}
		return resp
	}
	if refuse {
		e.count("monitor_would_refuse")
	}
	e.mu.Unlock()
	return e.forward(ctx, r)
}

// ---- operação: revisão, recuperação, retenção ----

// Review decide um item da fila de revisão (BK-O24); a decisão é auditada com o revisor.
func (e *Engine) Review(id string, approve bool, reviewer string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	it, ok, err := e.d.Store.TakeReview(id)
	if err != nil || !ok {
		return ErrConfig
	}
	if it.Cred != "" {
		rec, found, _ := e.d.Store.Credential(it.Cred)
		if found {
			if approve {
				rec.Status = CredActive
				_ = e.d.Store.PutCredential(rec)
				_ = e.d.Store.PutEdge(Edge{Cred: rec.Hash, Acct: rec.Acct, Status: EdgeActive, First: rec.Created, LastSeen: e.d.Clock.Now()})
			} else {
				_ = e.d.Store.DeleteCredential(rec.Hash)
			}
		}
	}
	e.d.Sink.Audit("review", map[string]string{"id": id, "approve": map[bool]string{true: "yes", false: "no"}[approve], "reviewer": reviewer, "reason": it.Reason})
	return nil
}

// IssueRecovery emite o código de recuperação do atendimento (BK-O92): uso único, 30 min, dois
// operadores em paranoia; a passkey criada com ele fica em quarentena.
func (e *Engine) IssueRecovery(ctx context.Context, login string, operators []string) (string, error) {
	canon, err := e.cfg.LoginField.canonical(login)
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	distinctOps := map[string]bool{}
	for _, o := range operators {
		if o != "" {
			distinctOps[o] = true
		}
	}
	need := 1
	if e.posture.Paranoid() {
		need = 2
	}
	if len(distinctOps) < need {
		e.mu.Unlock()
		return "", ErrSecondSignature
	}
	code := e.id()
	e.recovery[recoveryKey(e.cfg.PseudonymKey, code)] = &recoveryCode{acct: Pseudonym(e.cfg.PseudonymKey, canon), login: canon, expires: e.d.Clock.Now().Add(30 * time.Minute)}
	e.d.Sink.Audit("recovery_code", map[string]string{"acct": Pseudonym(e.cfg.PseudonymKey, canon), "operators": strings.Join(operators, ",")})
	e.mu.Unlock()
	entry, found, err := e.d.Directory.Lookup(ctx, canon)
	if err == nil && found {
		e.mu.Lock()
		e.notice(ctx, Request{Header: http.Header{}}, DirEntry{Email: entry.Email, PreviousEmail: entry.PreviousEmail}, true)
		e.mu.Unlock()
	}
	return code, nil
}

// recoveryKey é a chave sob a qual o código de recuperação é guardado: HMAC com a PseudonymKey, para
// que quem lê o mapa não consiga testar códigos sem a chave da implantação.
func recoveryKey(key []byte, code string) string {
	return keyedDigest(key, "possessio-recovery/1\x00", code)
}

func (e *Engine) onboardRecover(r Request) Response {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dbscMissing(r) {
		return e.unsupported(r)
	}
	p := e.preOf(r)
	k := recoveryKey(e.cfg.PseudonymKey, formField(r.Body, "recovery"))
	rc := e.recovery[k]
	delete(e.recovery, k)
	if p == nil || rc == nil || e.d.Clock.Now().After(rc.expires) {
		return jsonResp(http.StatusBadRequest, `{"error":"code_invalid"}`)
	}
	p.acct, p.login, p.quarantine, p.stage, p.found = rc.acct, rc.login, true, "code_ok", true
	return e.creationOptions(p)
}

// Purge aplica a retenção (BK-O82): arestas 90 dias depois do último uso; aparelhos e desvios vencidos.
func (e *Engine) Purge() (int, error) {
	e.codes.Purge()
	e.mu.Lock()
	e.purgeDiversions(e.d.Clock.Now())
	e.mu.Unlock()
	return e.d.Store.PurgeEdges(e.d.Clock.Now().Add(-90 * 24 * time.Hour))
}
