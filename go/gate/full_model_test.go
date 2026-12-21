// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/server"
)

// Ligação do gate com o modelo formal da decisão inteira (formal/PossessioFormal/Suite/GateFull.lean).
//
// Para cada pedido dos casos de contrato e das matrizes, observeFull pergunta a cada peça do gate, em separado e
// sempre, o que ela diz sobre o pedido (a forma dos cabeçalhos, o validador da prova, a assinatura do token, o
// certificado, o vínculo, o cadastro, os módulos, o cache de replay). Não segue a ordem de Gate.decide nem para
// na primeira recusa: quem decide quais respostas contam e em que ordem é o modelo. O teste grava a observação
// junto com a decisão que o gate tomou; formal/check.ts roda o oráculo do modelo sobre o arquivo e exige o mesmo
// tipo de decisão e o mesmo motivo em todo pedido.
//
// O arquivo versionado tem de ser o que este teste produz: se o gate ou os casos mudarem, o teste falha até o
// arquivo ser regravado (POSSESSIO_WRITE_OBSERVATIONS=1), e a lane formal confere o arquivo novo com o modelo.

const observationsFile = "gate-full-observations.json"

// variantsPerCase é quantas variações determinísticas cada caso ganha.
const variantsPerCase = 8

// recordingReplay anota o que o gate gravou no cache de replay, para a observação dizer "já visto" sem gravar.
type recordingReplay struct {
	inner server.ReplayCache
	mu    sync.Mutex
	seen  map[string]bool
	asked int // quantas vezes o gate perguntou, com ou sem resposta
}

func (r *recordingReplay) FirstSeen(a, b string, ttl time.Duration) (bool, error) {
	r.mu.Lock()
	r.asked++
	r.mu.Unlock()
	fresh, err := r.inner.FirstSeen(a, b, ttl)
	if err == nil {
		r.mu.Lock()
		r.seen[a+"\x00"+b] = true
		r.mu.Unlock()
	}
	return fresh, err
}

func (r *recordingReplay) has(p *server.ValidatedProof) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[p.JKT+"\x00"+p.JTI] || r.seen[p.JTI+"\x00"+p.JKT]
}

func moduleObs(m ProofModule, ctx *Context) map[string]any {
	out := map[string]any{"boundErr": false, "bound": false, "evalErr": false, "ok": false, "reason": "", "challenge": false}
	if m == nil {
		return out
	}
	b, err := m.Bound(ctx)
	out["boundErr"], out["bound"] = err != nil, err == nil && b
	r, err := m.Evaluate(ctx)
	out["evalErr"] = err != nil
	if err == nil {
		out["ok"], out["reason"], out["challenge"] = r.OK, r.Reason, r.Challenge
	}
	return out
}

// obsDefaults são os valores que o arquivo não grava: o oráculo (formal/Oracle.lean, gateFullCase) assume os mesmos
// quando o campo falta. Um valor diferente dos dois lados apareceria como divergência entre o modelo e o gate.
func obsDefaults() map[string]any {
	none := moduleObs(nil, nil)
	return map[string]any{
		"require": "dpop", "mode": "enforce", "stale": false, "stepUp": false, "pathOk": true,
		"overrideAmbiguous": false, "overrideOtherRoute": false, "proofHeader": "absent", "proofHeaderReason": "",
		"authState": "absent", "authReason": "", "legacyBrowser": false, "identitySpelling": false, "strayReason": "",
		"charsetBlock": false, "bodyUnknown": false, "postOverrideRisk": false, "bodyCarry": false,
		"schemeScanFound": false, "dbscInstalled": false, "dbscInputReason": "", "tokenFailure0": "",
		"schemeDpop": false, "unverifiedCnf": false, "cnfAmbiguous": false, "proofCheck": "", "tokenVerify": "none",
		"claimsCnf": false, "acrOk": true, "subVerified": nil, "subText": "", "unverifiedSub": "", "certFailure": "",
		"x5t": false, "bindVP": "", "bindV": "", "bindUP": "", "bindU": "", "registryUp": true,
		"proofDevFound": false, "proofDevActive": false, "proofDevSubject": "", "checkDevice": "", "uProofKey": "none",
		"straySubs": []string{}, "strayOk": []string{}, "strayTokens": 0, "unverifiedSigRejected": false,
		"withDevice": []string{}, "dbsc": none, "stepUpMod": none, "replay": "fresh",
	}
}

// sparse tira da observação o que é igual ao padrão.
func sparse(o map[string]any) map[string]any {
	d := obsDefaults()
	out := map[string]any{}
	for k, v := range o {
		if !reflect.DeepEqual(v, d[k]) {
			out[k] = v
		}
	}
	return out
}

func fakeJWT(payload map[string]any) string {
	p, _ := json.Marshal(payload)
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"ES256","typ":"at+jwt"}`)) + "." + e(p) + "." + e(bytes.Repeat([]byte{7}, 64))
}

// idpTestKey é a chave de teste do IdP dos casos de contrato (a mesma de tools/contract/generate-gate.ts, cuja parte
// pública está no JWKS de cada caso): com ela as variações assinam tokens que o gate verifica.
func idpTestKey() *ecdsa.PrivateKey {
	d, err := base64.RawURLEncoding.DecodeString("AcYCuSRgRd1TdOZpicp1zejsxhYYgLnFWDB6rZ29nrY")
	if err != nil {
		panic(err)
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		panic(err)
	}
	return k
}

// seeded é um gerador determinístico (splitmix64) para as variações: o mesmo caso dá sempre as mesmas variações,
// em qualquer máquina e versão de Go. Não protege nada; só escolhe quais pedidos de teste montar.
type seeded struct{ s uint64 }

func (r *seeded) next() uint64 {
	r.s += 0x9e3779b97f4a7c15
	z := r.s
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// Float64 em [0, 1).
func (r *seeded) Float64() float64 { return float64(r.next()>>11) / (1 << 53) }

// IntN em [0, n).
func (r *seeded) IntN(n int) int { return int(r.Float64() * float64(n)) }

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = deepCopy(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = deepCopy(e)
		}
		return l
	}
	return v
}

// caseVariant devolve uma variação determinística do caso (a semente sai do id e de k): outra exigência ou outro modo
// na rota, dependências fora do ar, módulos com respostas diversas, e mudanças no pedido que exercitam as recusas
// de forma (corpo, tokens fora do Authorization, troca de método, cabeçalhos repetidos). O pedido resultante não
// precisa fazer sentido para um cliente: o modelo tem de decidir como o gate em qualquer pedido.
func caseVariant(c map[string]any, k int) map[string]any {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", c["id"], k)))
	rng := &seeded{s: binary.BigEndian.Uint64(sum[:8])}
	pick := func(p float64) bool { return rng.Float64() < p }
	one := func(l ...string) string { return l[rng.IntN(len(l))] }
	v := deepCopy(c).(map[string]any)
	v["id"] = fmt.Sprintf("%s~v%d", c["id"], k)
	fx := v["fixture"].(map[string]any)
	now := time.Unix(fx["now"].(int64), 0).UTC()
	steps, ok := v["steps"].([]any)
	if !ok {
		steps = []any{map[string]any{"request": v["request"]}}
	}
	steps = steps[:1]
	r := steps[0].(map[string]any)["request"].(map[string]any)
	delete(r, "devices")
	headers := r["headers"].(map[string]any)
	// rota
	require, mode, stepUp := "", "", pick(0.2)
	focus := pick(0.12)
	if pick(0.5) {
		require = one("dpop", "dpop+device", "dpop+device+mtls", "dbsc", "dbsc-or-dpop", "reonboard")
	}
	if pick(0.5) {
		mode = one("enforce", "monitor", "off")
	}
	needsDbsc := false
	for _, x := range v["config"].(map[string]any)["routes"].([]any) {
		rt := x.(map[string]any)
		if require != "" {
			rt["require"] = require
		}
		if mode == "enforce" {
			for _, f := range []string{"mode", "owner", "setAt", "expiresAt", "changedBy"} {
				delete(rt, f)
			}
		} else if mode != "" {
			rt["mode"], rt["owner"], rt["changedBy"] = mode, "team", "someone@example.com"
			rt["setAt"], rt["expiresAt"] = now.Add(-24*time.Hour).Format(time.RFC3339), now.Add(13*24*time.Hour).Format(time.RFC3339)
		}
		if stepUp {
			rt["stepUp"] = []any{"passkey"}
		}
		if focus {
			rt["mode"], rt["owner"], rt["changedBy"] = one("off", "monitor"), "team", "someone@example.com"
			rt["setAt"], rt["expiresAt"] = now.Add(-24*time.Hour).Format(time.RFC3339), now.Add(13*24*time.Hour).Format(time.RFC3339)
		}
		if pick(0.1) {
			rt["acr"] = one("1", "2")
		}
		q, _ := rt["require"].(string)
		needsDbsc = needsDbsc || q == "dbsc" || q == "dbsc-or-dpop"
		fx["reonboard"] = fx["reonboard"] == true || q == "reonboard"
	}
	// rota por método: a mesma rota passa a valer só para GET e POST, e os outros métodos caem na rota padrão
	if pick(0.12) {
		for _, x := range v["config"].(map[string]any)["routes"].([]any) {
			x.(map[string]any)["methods"] = []any{"GET", "POST"}
		}
	}
	// dependências e módulos
	down := fx["down"].([]any)
	for _, d := range []string{"registry", "jwks", "replay"} {
		if pick(0.15) {
			down = append(down, d)
		}
	}
	// foco: só o IdP fora do ar, em modo off (a exceção do off e o sujeito não verificado)
	if focus {
		down = []any{"jwks"}
	}
	fx["down"] = down
	fx["stale"] = !focus && pick(0.05)
	module := func() map[string]any {
		m := map[string]any{"bound": pick(0.5), "boundErr": pick(0.1), "evalErr": pick(0.1), "ok": pick(0.5), "reason": "dbsc.NO_SESSION", "challenge": false}
		if pick(0.05) {
			m["input"] = "dbsc.MALFORMED"
		}
		if m["ok"] != true && pick(0.4) {
			m["reason"], m["challenge"] = "dbsc.PROOF", pick(0.5)
		}
		return m
	}
	delete(fx, "session")
	mods := map[string]any{}
	if needsDbsc || pick(0.5) {
		mods["dbsc"] = module()
	}
	if stepUp {
		m := module()
		m["reason"] = "stepup.REQUIRED"
		mods["step-up"] = m
	}
	fx["modules"] = mods
	devs := fx["devices"].([]any)
	for _, s := range []string{"user-2", "ghost"} {
		if pick(0.3) {
			devs = append(devs, map[string]any{"deviceId": "dev-" + s, "subject": s, "registeredJkts": []any{"jkt-of-" + s}, "certificateX5t": nil, "active": pick(0.7)})
		}
	}
	fx["devices"] = devs
	// pedido
	set := func(name string, vals ...string) {
		l := make([]any, len(vals))
		for i, s := range vals {
			l[i] = s
		}
		headers[name] = l
	}
	first := func(name string) string {
		if l, ok := headers[name].([]any); ok && len(l) > 0 {
			return l[0].(string)
		}
		return ""
	}
	form := "application/x-www-form-urlencoded"
	mutations := []func(){
		func() {
			set("content-type", form)
			set("content-length", "120")
			r["method"] = one("POST", "GET", "PUT")
		},
		func() { set("content-type", form); r["body"], r["bodySeen"] = "a=1&b=2", true },
		func() {
			set("content-type", one(form, "application/json"))
			r["body"], r["bodySeen"] = "access_token="+fakeJWT(map[string]any{"sub": one("user-1", "user-2", "ghost")}), pick(0.6)
			r["method"] = "POST"
		},
		func() { set("content-type", form+"; charset=ibm037"); r["body"], r["bodySeen"] = "a=1", true },
		func() { set("x-http-method-override", one("DELETE", "PUT", "GET")) },
		func() { set("x-http-method-override", "DELETE", "PUT") },
		func() {
			set("cookie", "sid="+fakeJWT(map[string]any{"sub": one("user-1", "user-2", "ghost", "nobody")}))
		},
		func() {
			set("cookie", "sid="+fakeJWT(map[string]any{"sub": "user-2", "cnf": map[string]any{"jkt": "x"}}))
		},
		func() {
			if p := first("dpop"); p != "" {
				set("dpop", p, p)
			}
		},
		func() { set("authorization", "Basic "+fakeJWT(map[string]any{"sub": one("user-2", "ghost")})) },
		func() { set("authorization", "Basic dXNlcjpwYXNz") },
		func() { set("possessio_context", "x") },
		func() {
			var l []string
			for i := 0; i < 9; i++ {
				l = append(l, fmt.Sprintf("t%d=%s", i, fakeJWT(map[string]any{"sub": fmt.Sprintf("many-%d", i)})))
			}
			set("cookie", strings.Join(l, "; "))
		},
		func() {
			r["path"] = one("/v1/accounts/%2e%2e/admin", "/v1/accounts/%2Fx", "/v1/accounts?access_token=abc", "/v1/accounts?access_token="+fakeJWT(map[string]any{"sub": "user-2"}))
		},
		func() { delete(headers, "authorization") },
		func() { delete(headers, "dpop") },
		func() {
			if a := first("authorization"); strings.HasPrefix(a, "DPoP ") {
				set("authorization", "Bearer "+strings.TrimPrefix(a, "DPoP "))
			} else if strings.HasPrefix(a, "Bearer ") {
				set("authorization", "DPoP "+strings.TrimPrefix(a, "Bearer "))
			}
		},
		func() { set("dpop", one("not a proof", "abc.def.ghi", fakeJWT(map[string]any{"jti": "x"}))) },
		func() { r["method"] = one("POST", "DELETE") },
		// o mesmo token com as claims mexidas e assinado de novo pelo IdP: sub numérico (com aparelho no cadastro para
		// esse usuário), cnf com outra grafia, outro usuário, sem sub
		func() {
			scheme, tok, ok := strings.Cut(first("authorization"), " ")
			p := strings.Split(tok, ".")
			if !ok || len(p) != 3 {
				return
			}
			raw, err := base64.RawURLEncoding.DecodeString(p[1])
			var claims map[string]any
			if err != nil || json.Unmarshal(raw, &claims) != nil {
				return
			}
			switch rng.IntN(4) {
			case 0:
				claims["sub"] = 12345
				fx["devices"] = append(fx["devices"].([]any), map[string]any{"deviceId": "dev-n", "subject": subText(float64(12345)),
					"registeredJkts": []any{"jkt-of-n"}, "certificateX5t": nil, "active": true})
			case 1:
				c, had := claims["cnf"]
				if !had {
					c = map[string]any{"jkt": "x"}
				}
				delete(claims, "cnf")
				claims["CNF"] = c
			case 2:
				claims["sub"] = one("user-2", "ghost")
			default:
				delete(claims, "sub")
			}
			set("authorization", scheme+" "+sign(idpTestKey(), map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, claims))
		},
		// corpo não visto, de novo: é a variação que exercita a regra do corpo
		func() {
			set("content-type", one(form, "application/json", "text/plain"))
			set("content-length", "70000")
			r["method"] = "POST"
		},
		func() { set("transfer-encoding", "chunked"); r["method"] = "POST" },
		func() { set("authorization", one("Bearer 1|abc", "Bearer", "Token token=abc", "Bearer a b")) },
		func() {
			set("authorization", "Basic "+fakeJWT(map[string]any{"sub": "user-2", "cnf": map[string]any{"jkt": "x"}}))
		},
		func() {
			e := base64.RawURLEncoding.EncodeToString
			tok := e([]byte(`{"alg":"ES256"}`)) + "." + e([]byte(`{"sub":"user-1","cnf":{"jkt":"a"},"cnf":{"jkt":"b"}}`)) + "." + e(bytes.Repeat([]byte{7}, 64))
			set("authorization", one("DPoP ", "Bearer ")+tok)
		},
		func() {
			e := base64.RawURLEncoding.EncodeToString
			set("dpop", e([]byte(`{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC"},"jwk":{"kty":"EC"}}`))+"."+e([]byte(`{"jti":"x"}`))+"."+e(bytes.Repeat([]byte{7}, 64)))
		},
	}
	for n := rng.IntN(3); n > 0; n-- {
		mutations[rng.IntN(len(mutations))]()
	}
	// rota do navegador legado: metade dos pedidos chega sem prova e com o token em Bearer, para que só o cnf do
	// token (e não a prova nem o esquema) diga que o cliente é nativo
	if require == "reonboard" && pick(0.5) {
		delete(headers, "dpop")
		if a := first("authorization"); strings.HasPrefix(a, "DPoP ") {
			set("authorization", "Bearer "+strings.TrimPrefix(a, "DPoP "))
		}
	}
	if pick(0.15) {
		second := deepCopy(steps[0]).(map[string]any)
		if pick(0.4) {
			second["request"].(map[string]any)["down"] = []any{one("registry", "replay", "jwks")}
		}
		steps = append(steps, second)
	}
	v["steps"] = steps
	delete(v, "request")
	return v
}

// observeFull devolve o que as peças do gate dizem sobre o pedido. g é um gate à parte, igual ao que decide, para
// que perguntar não mude o estado de quem responde (cache do JWKS, por exemplo).
func observeFull(g *Gate, reg *fixtureRegistry, replayDown bool, recorded *recordingReplay, in *CheckRequest) map[string]any {
	r := *in
	r.Headers = lowerHeaders(in.Headers)
	req := &r
	e := &eval{req: req, cfg: g.cfg.Load()}
	g.identityHeaders(e)
	o := obsDefaults()
	o["stale"], o["dbscInstalled"], o["registryUp"] = g.stale.Load(), g.mods["dbsc"] != nil, !reg.down
	path, ok := NormalizePath(req.RawPath)
	if !ok {
		o["pathOk"] = false
		return o
	}
	method := strings.ToUpper(req.Method)
	e.route = e.cfg.RouteFor(path, method)
	e.mode = e.route.effective(g.clock())
	e.htu, e.path = e.route.Origin+path, path
	require := e.route.Require
	o["require"], o["mode"], o["stepUp"] = require, e.mode, len(e.route.StepUp) > 0
	overrides, ambiguous := methodOverrides(req)
	o["overrideAmbiguous"] = ambiguous
	for _, m := range overrides {
		if e.cfg.RouteFor(path, strings.ToUpper(m)).ID != e.route.ID {
			o["overrideOtherRoute"] = true
		}
	}
	states := map[credentialState]string{credentialInvalid: "invalid", credentialAbsent: "absent", credentialSingle: "single", credentialOther: "other"}
	proofState, proofReason := proofInput(req.Headers["dpop"])
	o["proofHeader"], o["proofHeaderReason"] = states[proofState], proofReason
	auth := readAuthorization(req.Headers["authorization"])
	o["authState"], o["authReason"] = states[auth.state], auth.reason
	o["legacyBrowser"] = legacyBrowserAuthorization(require, proofState, req.Headers["authorization"])
	o["identitySpelling"] = identitySpelling(req.Headers, e.remove)
	work := newWorkBudget()
	stray := strayTokensIn(req.RawPath, req.Headers, work)
	bodyUnknown := !req.BodySeen
	if len(req.Body) > 0 {
		st, unknown := strayBodyIn(req.Body, req.Headers, work)
		stray.merge(st)
		bodyUnknown = bodyUnknown || unknown
	}
	carry := bodyCanCarryToken(req.Headers, len(req.Body) > 0)
	o["strayReason"], o["bodyUnknown"], o["bodyCarry"] = stray.reason, bodyUnknown, carry
	o["charsetBlock"] = len(req.Body) > 0 && !knownCharset(req.Headers) && bodyCanCarryToken(req.Headers, true)
	if bodyUnknown && method == "POST" && carry {
		for _, m := range []string{"PUT", "PATCH", "DELETE"} {
			if e.cfg.RouteFor(path, m).ID != e.route.ID {
				o["postOverrideRisk"] = true
			}
		}
	}
	subs := append([]string{}, stray.subs...)
	toks := append([]string{}, stray.toks...)
	if auth.state != credentialInvalid && len(req.Headers["authorization"]) == 1 &&
		(auth.state == credentialOther || !strings.EqualFold(auth.value.Scheme, "dpop") && !strings.EqualFold(auth.value.Scheme, "bearer")) {
		scan := scanDecoded(auth.value.Scheme + " " + auth.value.Token)
		o["schemeScanFound"] = scan.found
		subs = append(subs, scan.subs...)
		toks = append(toks, scan.toks...)
	}
	o["straySubs"] = subs
	// os sujeitos de fora do Authorization cujo token não foi recusado pela assinatura, e quantos tokens distintos
	strayOk := []string{}
	for i, s := range subs {
		if i >= len(toks) || !g.signatureRejected(e, toks[i]) {
			strayOk = append(strayOk, s)
		}
	}
	o["strayOk"], o["strayTokens"] = strayOk, distinctTokens(toks)
	if m, ok := g.mods["dbsc"].(ProofInputValidator); ok {
		if v := m.ValidateInput(req.Headers); !v.OK {
			o["dbscInputReason"] = v.Reason
		}
	}
	tokenFailure := auth.reason
	var token, scheme *string
	if auth.state == credentialSingle {
		a := auth.value
		if !strings.EqualFold(a.Scheme, "dpop") && !strings.EqualFold(a.Scheme, "bearer") {
			tokenFailure = "token.SCHEME"
		}
		scheme, token = &a.Scheme, &a.Token
		o["schemeDpop"] = strings.EqualFold(a.Scheme, "dpop")
		o["unverifiedCnf"], o["cnfAmbiguous"] = unverifiedCnf(a.Token) != nil, cnfAmbiguous(a.Token)
		o["unverifiedSub"] = unverifiedSub(a.Token)
		o["unverifiedSigRejected"] = g.signatureRejected(e, a.Token)
	}
	o["tokenFailure0"] = tokenFailure
	// a prova, como o passo 1 a pede
	var tokForProof *string
	if tokenFailure == "" {
		tokForProof = token
	}
	proof, err := g.eng(e).proofs.Check(server.DPoPRequest{DPoP: req.Headers["dpop"], Method: method, HTU: e.htu, AccessToken: tokForProof})
	if err != nil {
		o["proofCheck"] = "proof." + string(err.(*server.ProofError).Reason)
		proof = nil
	}
	// o token, como o passo 2 o verifica
	var claims map[string]any
	var sub *string
	if tokenFailure == "" {
		c, err := g.eng(e).tokens.Verify(*token)
		switch {
		case err == nil:
			claims = c
			o["tokenVerify"] = "ok"
			_, o["claimsCnf"] = c["cnf"].(map[string]any)
			o["acrOk"] = e.route.ACR == "" || c["acr"] == e.route.ACR
			if s, ok := c["sub"].(string); ok {
				sub = &s
				o["subVerified"] = s
			} else {
				o["subText"] = subText(c["sub"])
			}
		case err.(*server.TokenError).Reason == "UNKNOWN_KEY" && !g.eng(e).jwks.Available():
			o["tokenVerify"] = "jwksdown"
		default:
			o["tokenVerify"] = "token." + err.(*server.TokenError).Reason
		}
	}
	// o certificado vindo da borda
	ce := &eval{req: req, cfg: e.cfg, route: e.route, mode: e.mode}
	g.certificate(ce)
	o["certFailure"], o["x5t"] = ce.failure, ce.x5t != nil
	// o vínculo do token, com as claims verificadas ou só lidas, com a chave da prova ou sem ela
	if token != nil {
		bind := func(cnf map[string]any, withProof bool) string {
			var jkt *string
			if withProof && proof != nil {
				jkt = &proof.JKT
			}
			res, err := server.CheckTokenBinding(cnf, scheme, jkt, ce.x5t)
			if err != nil {
				return "binding." + err.(*server.BindingError).Reason
			}
			return string(res)
		}
		var verified map[string]any
		if claims != nil {
			verified, _ = claims["cnf"].(map[string]any)
		}
		unverified := unverifiedCnf(*token)
		o["bindVP"], o["bindV"], o["bindUP"], o["bindU"] = bind(verified, true), bind(verified, false), bind(unverified, true), bind(unverified, false)
	}
	// o cadastro, lido direto da lista de aparelhos: o que ele responderia se estivesse no ar
	byKey := func(jkt string) *server.DeviceRecord {
		for _, d := range reg.devices {
			for _, k := range d.RegisteredJKTs {
				if k == jkt {
					return d
				}
			}
		}
		return nil
	}
	seenSub := map[string]bool{}
	with := []string{}
	for _, d := range reg.devices {
		if !seenSub[d.Subject] {
			seenSub[d.Subject] = true
			with = append(with, d.Subject)
		}
	}
	sort.Strings(with)
	o["withDevice"] = with
	if proof != nil {
		dev := byKey(proof.JKT)
		if dev != nil {
			o["proofDevFound"], o["proofDevActive"], o["proofDevSubject"] = true, dev.Active, dev.Subject
		}
		if sub != nil {
			if _, err := server.CheckDevice(dev, sub, &proof.JKT, ce.x5t); err != nil {
				o["checkDevice"] = "device." + err.(*server.DeviceError).Reason
			}
		}
		if replayDown {
			o["replay"] = "down"
		} else if recorded.has(proof) {
			o["replay"] = "seen"
		}
	}
	if proofState == credentialSingle {
		switch jkt, unknown := unverifiedProofJKT(req.Headers["dpop"][0]); {
		case unknown:
			o["uProofKey"] = "unknown"
		case jkt == "":
			o["uProofKey"] = "none"
		case byKey(jkt) != nil:
			o["uProofKey"] = "registered"
		default:
			o["uProofKey"] = "unregistered"
		}
	}
	e.claims = claims
	ctx := g.context(e)
	o["dbsc"] = moduleObs(g.mods["dbsc"], ctx)
	o["stepUpMod"] = moduleObs(g.mods["step-up"], ctx)
	return o
}

func decisionKind(d Decision) string {
	switch {
	case d.Forward:
		return d.Kind
	case d.Kind == "challenge":
		return "challenge"
	case d.Status == 503:
		return "unavailable"
	}
	return "deny"
}

// fullModelSources são os arquivos de casos cujos pedidos alimentam a comparação.
var fullModelSources = []string{"gate-cases.json", "gate-device-matrix-cases.json", "gate-token-route-matrix-cases.json"}

func TestGateFullModel(t *testing.T) {
	contract, err := os.OpenRoot(filepath.Join("..", "..", "spec", "contract"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = contract.Close() }()
	var lines []string
	for _, file := range fullModelSources {
		raw, err := contract.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		root, err := parseBig(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range root["cases"].([]any) {
			c := v.(map[string]any)
			if k := c["kind"]; k != "gate" && k != "gate-matrix" && k != "gate-token-route-matrix" {
				continue
			}
			all := []map[string]any{c}
			for k := 1; k <= variantsPerCase; k++ {
				all = append(all, caseVariant(c, k))
			}
			for _, c := range all {
				id := c["id"].(string)
				rec := &recordingReplay{seen: map[string]bool{}}
				wrapReplay = func(inner server.ReplayCache) server.ReplayCache { rec.inner = inner; return rec }
				h, err := newHarness(t, c)
				wrapReplay = nil
				if err != nil {
					if strings.Contains(id, "~v") {
						continue // a variação deu uma configuração que o gate recusa ao carregar
					}
					t.Fatalf("%s: configuração recusada: %v", id, err)
				}
				watcher, err := newHarness(t, c)
				if err != nil {
					t.Fatal(err)
				}
				steps, ok := c["steps"].([]any)
				if !ok {
					steps = []any{map[string]any{"request": c["request"]}}
				}
				for i, s := range steps {
					r := s.(map[string]any)["request"].(map[string]any)
					if d, ok := r["devices"]; ok {
						h.registry.devices = devices(d)
						watcher.registry.devices = devices(d)
					}
					// o passo pode derrubar uma dependência que estava no ar no passo anterior
					if l, ok := r["down"].([]any); ok {
						for _, d := range l {
							h.down[d.(string)], watcher.down[d.(string)] = true, true
						}
						h.registry.down, watcher.registry.down = h.down["registry"], h.down["registry"]
					}
					obs := observeFull(watcher.gate, watcher.registry, watcher.down["replay"], rec, request(watcher, r))
					asked := rec.asked
					calls := 0
					if h.flow != nil {
						calls = len(h.flow.calls)
					}
					d := h.gate.Check(request(h, r))
					got := map[string]any{"kind": decisionKind(d), "reason": d.Reason, "asksReplay": rec.asked > asked}
					if h.flow != nil && len(h.flow.calls) > calls {
						got["kind"], got["reason"] = "browser", "" // a decisão foi do fluxo do navegador
					}
					line, err := json.Marshal(map[string]any{"id": id + "#" + string(rune('1'+i)), "obs": sparse(obs), "gate": got})
					if err != nil {
						t.Fatal(err)
					}
					lines = append(lines, string(line))
				}
			}
		}
	}
	if len(lines) < 5000 {
		t.Fatalf("esperava ao menos 5000 pedidos observados, foram %d", len(lines))
	}
	var b bytes.Buffer
	b.WriteString("{\n \"$comment\": \"Gravado por go/gate/full_model_test.go (TestGateFullModel): o que as peças do gate dizem de cada pedido e o que o gate decidiu. Entrada de `lake exe oracle gate-full`. Não editar à mão.\",\n \"cases\": [\n")
	b.WriteString(strings.Join(lines, ",\n"))
	b.WriteString("\n ]\n}\n")
	path := "spec/contract/" + observationsFile
	if os.Getenv("POSSESSIO_WRITE_OBSERVATIONS") == "1" {
		if err := contract.WriteFile(observationsFile, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("%d pedidos gravados em %s", len(lines), path)
		return
	}
	have, err := contract.ReadFile(observationsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, b.Bytes()) {
		t.Fatalf("%s não é o que o gate produz hoje; regrave com POSSESSIO_WRITE_OBSERVATIONS=1 go test ./gate -run TestGateFullModel e rode a lane formal", observationsFile)
	}
}
