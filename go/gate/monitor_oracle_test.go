// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// forgedTokens monta, para um sujeito, tokens cuja assinatura não confere de vez: assinado por outra chave com o kid
// do IdP, kid que o IdP não tem, alg fora da lista, assinatura cortada, e a assinatura verdadeira de outro sujeito com o sub trocado.
func (f *r4fix) forgedTokens(sub string) map[string]string {
	now := f.now.Unix()
	claims := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": sub, "iat": now, "exp": now + 600}
	b64 := func(v any) string { raw, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(raw) }
	other := strings.Split(f.tok("outra-pessoa", nil), ".") // assinado de verdade, para outro sujeito
	good := f.tok(sub, nil)
	parts := strings.Split(good, ".")
	return map[string]string{
		"outra chave":        sign(f.atk, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, claims),
		"kid desconhecido":   sign(f.atk, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "nao-existe"}, claims),
		"alg none":           b64(map[string]any{"alg": "none", "kid": "idp-1"}) + "." + b64(claims) + ".",
		"assinatura cortada": parts[0] + "." + parts[1] + "." + parts[2][:20],
		"sub trocado":        other[0] + "." + b64(claims) + "." + other[2],
	}
}

// oracleRequest manda o token forjado no Authorization, com a prova DPoP do próprio atacante (ath do token forjado) ou
// sem prova nenhuma, e com o esquema DPoP ou outro esquema.
func (f *r4fix) oracleRequest(path, tok string, proof bool, scheme string) *CheckRequest {
	r := bare("GET", path)
	r.Headers["authorization"] = []string{scheme + " " + tok}
	if proof {
		r.Headers["dpop"] = []string{f.proofFor(f.atk, "GET", path, tok)}
	}
	return r
}

// decisionView é o que o cliente observa da decisão: status, motivo, corpo e cabeçalhos de resposta; e o que vai ao
// backend quando passa, sem o identificador do pedido nem o carimbo de tempo da asserção.
func decisionView(d Decision) Decision {
	d.Set = nil
	d.Flow, d.Agent, d.Risk = nil, nil, nil
	return d
}

// ST-1120, BK-X3. Em monitor e off, um token cuja assinatura não confere revelava se o sujeito tem aparelho: o sub não verificado ia ao
// cadastro, e quem tinha aparelho recebia 401 enquanto quem não tinha passava. Agora o sub de um token recusado pela
// assinatura não vai ao cadastro em modo nenhum: a resposta (status, motivo, corpo, cabeçalhos) é a mesma para o
// sujeito com aparelho (user-1) e sem (ninguem), em enforce, monitor e off, nas rotas com e sem aparelho; e nenhuma
// consulta por sujeito acontece, então o tempo da resposta também não depende do cadastro.
func TestForgedTokenDoesNotRevealDeviceInAnyMode(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		withDev, noDev := f.forgedTokens("user-1"), f.forgedTokens("ninguem")
		for name := range withDev {
			for _, path := range []string{"/v1/files/x", "/v1/accounts/x"} {
				for _, proof := range []bool{false, true} {
					for _, scheme := range []string{"DPoP", "Bearer", "Token"} {
						what := fmt.Sprintf("%s, %s, %s, prova=%t, esquema %s", mode, name, path, proof, scheme)
						before := f.reg.bound.Load()
						a := f.g.Check(f.oracleRequest(path, withDev[name], proof, scheme))
						b := f.g.Check(f.oracleRequest(path, noDev[name], proof, scheme))
						if n := f.reg.bound.Load() - before; n != 0 {
							t.Errorf("%s: %d consultas ao cadastro pelo sub de um token forjado", what, n)
						}
						if !reflect.DeepEqual(decisionView(a), decisionView(b)) {
							t.Errorf("%s: resposta diferente com e sem aparelho:\n com: %+v\n sem: %+v", what, decisionView(a), decisionView(b))
						}
						if mode == "enforce" && a.Forward {
							t.Errorf("%s: token forjado passou em enforce", what)
						}
					}
				}
			}
		}
		// Em monitor, na rota sem aparelho, o pedido continua passando e sendo registrado, para os dois sujeitos.
		if mode == "monitor" {
			for _, sub := range []string{"user-1", "ninguem"} {
				if d := f.g.Check(f.oracleRequest("/v1/files/x", f.forgedTokens(sub)["outra chave"], false, "DPoP")); !d.Forward || d.Reason == "" {
					t.Errorf("monitor, %s: %s %q; monitor deixa passar e registra o motivo", sub, d.Kind, d.Reason)
				}
			}
		}
	}
}

// O anti-downgrade continua (BK-X3): um token de assinatura válida de quem tem aparelho, mandado sem a prova do
// aparelho, ainda é recusado em monitor e off, também com o esquema errado e também expirado (a assinatura confere e o
// sub é do IdP). Só o token recusado pela assinatura deixou de ir ao cadastro.
func TestSignedTokenOfDeviceOwnerStillRefusedInRelaxedModes(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		valid := f.tok("user-1", nil)
		expired := func() string {
			f.now = f.now.Add(-2 * 3600e9)
			defer func() { f.now = f.now.Add(2 * 3600e9) }()
			return f.tok("user-1", nil)
		}()
		for name, tok := range map[string]string{"válido": valid, "expirado": expired} {
			for _, scheme := range []string{"Bearer", "Token"} {
				if d := f.g.Check(f.oracleRequest("/v1/files/x", tok, false, scheme)); d.Forward {
					t.Errorf("%s, token %s, esquema %s: %s %q; dono de aparelho sem a prova dele não passa", mode, name, scheme, d.Kind, d.Reason)
				}
			}
		}
		if d := f.g.Check(f.oracleRequest("/v1/files/x", f.tok("ninguem", nil), false, "Bearer")); !d.Forward {
			t.Errorf("%s: token válido de quem não tem aparelho: %s %q; o modo relaxado deixa passar", mode, d.Kind, d.Reason)
		}
	}
}

// O mesmo para um token forjado fora do Authorization (cookie, outro cabeçalho): o sub dele não vai ao cadastro, e a
// resposta é a mesma com e sem aparelho; um token de assinatura válida de quem tem aparelho num cookie continua
// recusado em modo relaxado (BK-X3).
func TestForgedTokenOutsideAuthorizationDoesNotRevealDevice(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		withDev, noDev := f.forgedTokens("user-1"), f.forgedTokens("ninguem")
		for name := range withDev {
			for _, where := range []string{"cookie", "x-session"} {
				mk := func(tok string) *CheckRequest {
					r := bare("GET", "/v1/files/x")
					if where == "cookie" {
						r.Headers["cookie"] = []string{"sessao=" + tok}
					} else {
						r.Headers[where] = []string{tok}
					}
					return r
				}
				before := f.reg.bound.Load()
				a, b := f.g.Check(mk(withDev[name])), f.g.Check(mk(noDev[name]))
				if n := f.reg.bound.Load() - before; n != 0 {
					t.Errorf("%s, %s em %s: %d consultas ao cadastro", mode, name, where, n)
				}
				if !reflect.DeepEqual(decisionView(a), decisionView(b)) {
					t.Errorf("%s, %s em %s: resposta diferente:\n com: %+v\n sem: %+v", mode, name, where, decisionView(a), decisionView(b))
				}
			}
		}
		if mode != "enforce" {
			r := bare("GET", "/v1/files/x")
			r.Headers["cookie"] = []string{"sessao=" + f.tok("user-1", nil)}
			if d := f.g.Check(r); d.Forward {
				t.Errorf("%s: token válido de quem tem aparelho num cookie passou: %s %q", mode, d.Kind, d.Reason)
			}
		}
	}
}

// ST-1120. Cada token distinto fora do Authorization custa uma verificação de assinatura: acima de maxStrayTokens o pedido é
// recusado com request.TOO_MANY_TOKENS, sem consulta ao cadastro e com a mesma resposta tenha o sujeito aparelho ou
// não; no teto, segue a regra de sempre.
func TestManyForgedStrayTokensAreCappedWithoutRevealingDevice(t *testing.T) {
	for _, mode := range allModes {
		f := r4(t, mode, false)
		now := f.now.Unix()
		mk := func(sub string, n int) *CheckRequest {
			var toks []string
			for i := range n {
				claims := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": sub, "iat": now, "exp": now + 600, "jti": fmt.Sprint("j", i)}
				toks = append(toks, sign(f.atk, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, claims))
			}
			r := bare("GET", "/v1/files/x")
			r.Headers["x-session"] = toks
			return r
		}
		for _, n := range []int{maxStrayTokens, maxStrayTokens + 1} {
			before := f.reg.bound.Load()
			a, b := f.g.Check(mk("user-1", n)), f.g.Check(mk("ninguem", n))
			if c := f.reg.bound.Load() - before; c != 0 {
				t.Errorf("%s, %d tokens: %d consultas ao cadastro", mode, n, c)
			}
			if !reflect.DeepEqual(decisionView(a), decisionView(b)) {
				t.Errorf("%s, %d tokens: resposta diferente:\n com: %+v\n sem: %+v", mode, n, decisionView(a), decisionView(b))
			}
			capped := a.Reason == "request.TOO_MANY_TOKENS"
			if mode != "enforce" && capped != (n > maxStrayTokens) || capped && a.Forward || mode == "enforce" && a.Forward {
				t.Errorf("%s, %d tokens: %s %q", mode, n, a.Kind, a.Reason)
			}
		}
	}
}

// O teto de maxStrayTokens deixa folga para um cabeçalho com tokens colados: a leitura acha também pedaços que cruzam
// a fronteira entre eles (perto de dois por token). maxSubjects tokens forjados num só valor não chegam ao teto.
func TestPastedStrayTokensUpToMaxSubjectsAreNotCapped(t *testing.T) {
	for _, mode := range []string{"monitor", "off"} {
		f := r4(t, mode, false)
		now := f.now.Unix()
		var toks []string
		for i := range maxSubjects {
			claims := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": fmt.Sprint("u", i), "iat": now, "exp": now + 600, "jti": fmt.Sprint("p", i)}
			toks = append(toks, sign(f.atk, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, claims))
		}
		for _, sep := range []string{",", " ", ""} {
			r := bare("GET", "/v1/files/x")
			r.Headers["x-session"] = []string{strings.Join(toks, sep)}
			if d := f.g.Check(r); d.Reason == "request.TOO_MANY_TOKENS" {
				t.Errorf("%s, %d tokens colados com %q: recusado pelo teto", mode, maxSubjects, sep)
			}
		}
	}
}

// Fronteira do teto de tokens fora do Authorization: com 64 tokens distintos a assinatura de cada um é conferida e o
// pedido segue a regra de sempre; com 65 é request.TOO_MANY_TOKENS. Os números são literais de propósito: o teto
// documentado (64 verificações por pedido) não muda sem mudar este teste.
func TestStrayTokenCapBoundary(t *testing.T) {
	f := r4(t, "monitor", false)
	now := f.now.Unix()
	mk := func(n int) *CheckRequest {
		var toks []string
		for i := range n {
			claims := map[string]any{"iss": "https://idp.example.com", "aud": "api", "sub": "ninguem", "iat": now, "exp": now + 600, "jti": fmt.Sprint("b", i)}
			toks = append(toks, sign(f.atk, map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "idp-1"}, claims))
		}
		r := bare("GET", "/v1/files/x")
		r.Headers["x-session"] = toks
		return r
	}
	if d := f.g.Check(mk(64)); d.Reason == "request.TOO_MANY_TOKENS" {
		t.Fatalf("64 tokens fora do Authorization recusados pelo teto: %s %q", d.Kind, d.Reason)
	}
	if d := f.g.Check(mk(65)); d.Reason != "request.TOO_MANY_TOKENS" || d.Forward {
		t.Fatalf("65 tokens fora do Authorization: %s %q, quer request.TOO_MANY_TOKENS", d.Kind, d.Reason)
	}
}
