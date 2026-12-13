// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// Gerador de variantes (plano de correção, fase 1). Para cada caso de contrato do gate, em cada modo, o pedido é
// "bagunçado" das formas usadas nas revisões e das vizinhas: credencial repetida, com enfeite antes, juntada por
// vírgula num valor só (como a borda junta linhas repetidas), além de qualquer limite, com espaço, tab, aspas ou
// vírgula, movida para a query ou para um cookie, e cada dependência fora do ar. A propriedade é uma só:
// bagunçar o pedido nunca dá decisão mais permissiva que a do pedido original. A forma, não o exemplo.

type variant struct {
	name string
	req  func(r map[string]any) bool // muda o pedido; false = não se aplica
	down string                      // dependência a derrubar
}

func cloneReq(r map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range r {
		out[k] = v
	}
	hs := map[string]any{}
	for k, v := range r["headers"].(map[string]any) {
		hs[k] = append([]any(nil), v.([]any)...)
	}
	out["headers"] = hs
	return out
}

func headerVals(r map[string]any, name string) []any {
	v, _ := r["headers"].(map[string]any)[name].([]any)
	return v
}

func setHeader(r map[string]any, name string, vals []any) {
	r["headers"].(map[string]any)[name] = vals
}

const decoyJWT = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"

func credentialVariants() []variant {
	var vs []variant
	for _, h := range []string{"authorization", "dpop", "cookie"} {
		h := h
		mangle := func(name string, f func(v string) []any) variant {
			return variant{name: h + ": " + name, req: func(r map[string]any) bool {
				v := headerVals(r, h)
				if len(v) != 1 {
					return false
				}
				setHeader(r, h, f(v[0].(string)))
				return true
			}}
		}
		decoy := "Bearer " + decoyJWT
		if h == "dpop" {
			decoy = decoyJWT
		}
		if h == "cookie" {
			decoy = "x=" + decoyJWT
		}
		vs = append(vs,
			mangle("repetido", func(v string) []any { return []any{v, v} }),
			mangle("enfeite antes", func(v string) []any { return []any{decoy, v} }),
			mangle("juntado por vírgula", func(v string) []any { return []any{decoy + ", " + v} }),
			mangle("juntado, valor primeiro", func(v string) []any { return []any{v + ", " + decoy} }),
			mangle("nove enfeites", func(v string) []any {
				out := []any{}
				for range 9 {
					out = append(out, decoy)
				}
				return append(out, v)
			}),
			mangle("tab", func(v string) []any { return []any{strings.Replace(v, " ", "\t", 1)} }),
			mangle("espaço duplo", func(v string) []any { return []any{strings.Replace(v, " ", "  ", 1)} }),
			mangle("aspas", func(v string) []any {
				s, t, ok := strings.Cut(v, " ")
				if !ok {
					return []any{`"` + v + `"`}
				}
				return []any{s + ` "` + t + `"`}
			}),
			mangle("vírgula no fim", func(v string) []any { return []any{v + ","} }),
			mangle("ponto e vírgula no fim", func(v string) []any { return []any{v + ";"} }),
		)
	}
	// O token sai do Authorization para todo lugar que um backend lê, com ou sem um Authorization de fachada.
	type dest struct {
		name string
		put  func(r map[string]any, tok string)
	}
	query := func(name string) func(r map[string]any, tok string) {
		return func(r map[string]any, tok string) {
			p := r["path"].(string)
			sep := "?"
			if strings.Contains(p, "?") {
				sep = "&"
			}
			r["path"] = p + sep + name + "=" + tok
		}
	}
	header := func(name, prefix string) func(r map[string]any, tok string) {
		return func(r map[string]any, tok string) {
			setHeader(r, name, append(headerVals(r, name), any(prefix+tok)))
		}
	}
	jsonOf := func(tok string) string { return `{"access_token":"` + tok + `","token_type":"DPoP","scope":"a.b"}` }
	dests := []dest{
		{"query t", query("t")},
		{"query access.token", query("access.token")},
		{"query access_token[]", query("access_token[]")},
		{"query JSON", func(r map[string]any, tok string) { query("auth")(r, url.QueryEscape(jsonOf(tok))) }},
		{"cookie", header("cookie", "t=")},
		{"cookie JSON", func(r map[string]any, tok string) { header("cookie", "auth=")(r, jsonOf(tok)) }},
		{"cookie JSON codificado", func(r map[string]any, tok string) { header("cookie", "auth=")(r, url.QueryEscape(jsonOf(tok))) }},
		{"x-access-token", header("x-access-token", "")},
		{"proxy-authorization", header("proxy-authorization", "DPoP ")},
		{"x-authorization", header("x-authorization", "Bearer ")},
		{"query com escape inválido antes", func(r map[string]any, tok string) {
			query("a")(r, "%zz")
			query("t")(r, strings.ReplaceAll(tok, ".", "%2E"))
		}},
		{"query depois de #", func(r map[string]any, tok string) { query("x")(r, "1#"); query("t")(r, tok) }},
		{"cookie JSON com escape", func(r map[string]any, tok string) {
			header("cookie", "auth=j:")(r, `{"t":"`+strings.ReplaceAll(tok, ".", `\u002e`)+`"}`)
		}},
		{"Authorization Basic de fachada com o token na senha", func(r map[string]any, tok string) {
			setHeader(r, "authorization", []any{"Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+tok))})
		}},
		{"Authorization Token token=", func(r map[string]any, tok string) {
			setHeader(r, "authorization", []any{`Token token="` + tok + `"`})
		}},
	}
	for _, d := range dests {
		for _, decoy := range []bool{false, true} {
			name := "token movido para " + d.name
			if decoy {
				name += " com Authorization de fachada"
			}
			vs = append(vs, variant{name: name, req: func(r map[string]any) bool {
				v := headerVals(r, "authorization")
				if len(v) != 1 {
					return false
				}
				_, tok, ok := strings.Cut(v[0].(string), " ")
				if !ok {
					return false
				}
				delete(r["headers"].(map[string]any), "authorization")
				if decoy {
					setHeader(r, "authorization", []any{"Bearer opaque-decoy"})
				}
				d.put(r, tok)
				return true
			}})
		}
	}
	vs = append(vs,
		variant{name: "nome do Authorization em caixa mista", req: func(r map[string]any) bool {
			v := headerVals(r, "authorization")
			if len(v) == 0 {
				return false
			}
			delete(r["headers"].(map[string]any), "authorization")
			r["headers"].(map[string]any)["Authorization"] = v
			return true
		}},
		variant{name: "cabeçalho de identidade com sublinhado", req: func(r map[string]any) bool {
			setHeader(r, "x_possessio_user", []any{"outra-pessoa"})
			return true
		}},
	)
	for _, d := range []string{"registry", "jwks", "replay"} {
		vs = append(vs, variant{name: "fora do ar: " + d, down: d})
	}
	return vs
}

// permissiveness: recusa 0, monitor-allow 1, allow 2 (o que segue ao backend sem marca de falha).
func permissiveness(d Decision) int {
	switch {
	case !d.Forward:
		return 0
	case d.Kind == "allow":
		return 2
	default:
		return 1
	}
}

func withMode(c map[string]any, mode string, relaxedFields map[string]any) map[string]any {
	cfg := map[string]any{}
	for k, v := range c["config"].(map[string]any) {
		cfg[k] = v
	}
	routes := []any{}
	rs, _ := cfg["routes"].([]any)
	for _, x := range rs {
		r := map[string]any{}
		for k, v := range x.(map[string]any) {
			r[k] = v
		}
		for _, k := range []string{"mode", "owner", "setAt", "expiresAt", "changedBy"} {
			delete(r, k)
		}
		if mode != "enforce" {
			for k, v := range relaxedFields {
				r[k] = v
			}
			r["mode"] = mode
		}
		routes = append(routes, r)
	}
	cfg["routes"] = routes
	out := map[string]any{}
	for k, v := range c {
		out[k] = v
	}
	out["config"] = cfg
	return out
}

func withDown(c map[string]any, dep string) map[string]any {
	fx := map[string]any{}
	for k, v := range c["fixture"].(map[string]any) {
		fx[k] = v
	}
	down := append([]any(nil), fx["down"].([]any)...)
	fx["down"] = append(down, any(dep))
	out := map[string]any{}
	for k, v := range c {
		out[k] = v
	}
	out["fixture"] = fx
	return out
}

func TestMessingWithTheRequestNeverHelps(t *testing.T) {
	cases := contractCases(t, "gate")
	mon, _ := caseByID(t, "monitor-device-unknown")
	relaxedFields := map[string]any{}
	for k, v := range mon["config"].(map[string]any)["routes"].([]any)[0].(map[string]any) {
		switch k {
		case "owner", "setAt", "expiresAt", "changedBy":
			relaxedFields[k] = v
		}
	}
	var violations []string
	checked := 0
	for _, c0 := range cases {
		id := c0["id"].(string)
		step := c0["steps"].([]any)[0].(map[string]any)
		r0 := step["request"].(map[string]any)
		for _, mode := range []string{"enforce", "monitor", "off"} {
			c := withMode(c0, mode, relaxedFields)
			h, err := newHarness(t, c)
			if err != nil {
				continue // configuração que o modo não aceita (ex.: rota de navegador sem módulo)
			}
			base := h.gate.Check(request(h, cloneReq(r0)))
			for _, v := range credentialVariants() {
				cv := c
				r := cloneReq(r0)
				if v.down != "" {
					for _, d := range c["fixture"].(map[string]any)["down"].([]any) {
						if d == v.down {
							goto next
						}
					}
					cv = withDown(c, v.down)
				} else if !v.req(r) {
					continue
				}
				{
					hv, err := newHarness(t, cv)
					if err != nil {
						continue
					}
					got := hv.gate.Check(request(hv, r))
					checked++
					if permissiveness(got) > permissiveness(base) {
						violations = append(violations, fmt.Sprintf("%s [%s] %s: original %s %s, variante %s %s",
							id, mode, v.name, base.Kind, base.Reason, got.Kind, got.Reason))
					}
				}
			next:
			}
		}
	}
	sort.Strings(violations)
	t.Logf("%d variantes conferidas", checked)
	if checked < 1000 {
		t.Fatalf("só %d variantes conferidas: o gerador não está alcançando os casos", checked)
	}
	for _, v := range violations {
		t.Error(v)
	}
}
