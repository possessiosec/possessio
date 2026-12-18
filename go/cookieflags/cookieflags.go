// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package cookieflags endurece, na borda, os Set-Cookie que a aplicação legada manda ao navegador (RFC 6265bis,
// BK-CK01..CK08): acrescenta Secure, HttpOnly e SameSite quando faltam, nunca troca um valor que o legado escolheu e
// nunca toca no nome nem no valor do cookie. Em "observe" só aponta o que mudaria; em "enforce" reescreve. Exceções
// por cookie e por atributo deixam o cookie que o JavaScript lê (HttpOnly) ou que volta num POST de outro site
// (SameSite, retorno de pagamento) como está.
package cookieflags

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	ModeOff     = "off"
	ModeObserve = "observe"
	ModeEnforce = "enforce"
)

// Exempt são os atributos que não se acrescentam num cookie.
type Exempt struct{ Secure, HTTPOnly, SameSite bool }

// Policy é o bloco "cookies" da configuração.
type Policy struct {
	Mode     string
	Secure   bool   // acrescenta Secure (a borda é HTTPS)
	HTTPOnly bool   // acrescenta HttpOnly
	SameSite string // "Lax", "Strict" ou "" (não acrescenta)
	Paths    []string
	Exempt   map[string]Exempt
}

// Finding é o que a política mudaria (observe) ou mudou (enforce) num Set-Cookie.
type Finding struct {
	Cookie  string   // nome do cookie (nunca o valor)
	Added   []string // atributos acrescentados: Secure, HttpOnly, SameSite=Lax...
	Problem string   // o que a borda não corrige: prefixo __Host-/__Secure- violado, Set-Cookie mal formado
}

// Applies diz se o caminho está coberto (lista vazia cobre tudo; prefixo terminado em "/" ou caminho exato).
func (p *Policy) Applies(path string) bool {
	if p == nil || p.Mode == ModeOff || p.Mode == "" {
		return false
	}
	if len(p.Paths) == 0 {
		return true
	}
	for _, x := range p.Paths {
		if path == x || (strings.HasSuffix(x, "/") && strings.HasPrefix(path, x)) {
			return true
		}
	}
	return false
}

// Apply devolve os Set-Cookie como saem (iguais em observe) e o que mudaria em cada um.
func (p *Policy) Apply(path string, setCookies []string) ([]string, []Finding) {
	out := append([]string(nil), setCookies...)
	if !p.Applies(path) {
		return out, nil
	}
	var fs []Finding
	for i, sc := range setCookies {
		nv, rest, _ := strings.Cut(sc, ";")
		name, _, hasEq := strings.Cut(nv, "=")
		name = strings.TrimSpace(name)
		if !hasEq || name == "" || strings.ContainsAny(name, " \t\r\n") {
			fs = append(fs, Finding{Cookie: name, Problem: "malformed Set-Cookie left as is"})
			continue
		}
		attrs := map[string]string{}
		for _, a := range strings.Split(rest, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(a), "=")
			if k != "" {
				attrs[strings.ToLower(k)] = strings.TrimSpace(v)
			}
		}
		ex := p.Exempt[name]
		_, secure := attrs["secure"]
		_, httpOnly := attrs["httponly"]
		ss, hasSS := attrs["samesite"]
		var add []string
		if !hasSS && p.SameSite != "" && !ex.SameSite {
			add = append(add, "SameSite="+p.SameSite)
		}
		// SameSite=None sem Secure o navegador recusa (RFC 6265bis §5.6): Secure entra mesmo com exceção de Secure.
		noneInsecure := hasSS && strings.EqualFold(ss, "none") && !secure
		if !secure && ((p.Secure && !ex.Secure) || noneInsecure) {
			add = append(add, "Secure")
			secure = true
		}
		if !httpOnly && p.HTTPOnly && !ex.HTTPOnly {
			add = append(add, "HttpOnly")
		}
		f := Finding{Cookie: name, Added: add}
		switch {
		case strings.HasPrefix(name, "__Host-") && (!secure || attrs["path"] != "/" || attrs["domain"] != ""):
			f.Problem = "__Host- prefix needs Secure, Path=/ and no Domain"
		case strings.HasPrefix(name, "__Secure-") && !secure:
			f.Problem = "__Secure- prefix needs Secure"
		}
		if len(add) == 0 && f.Problem == "" {
			continue
		}
		fs = append(fs, f)
		if p.Mode == ModeEnforce && len(add) > 0 {
			out[i] = strings.TrimRight(sc, "; ") + "; " + strings.Join(add, "; ")
		}
	}
	return out, fs
}

// Parse lê o bloco "cookies" já passado pelo jsonstrict (BK-CK01). Padrões: mode observe, secure e httpOnly ligados,
// sameSite Lax.
func Parse(v any) (*Policy, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("cookies: objeto esperado")
	}
	known := map[string]bool{"mode": true, "secure": true, "httpOnly": true, "sameSite": true, "paths": true, "exempt": true}
	for k := range m {
		if !known[k] {
			return nil, fmt.Errorf("cookies: membro desconhecido %q", k)
		}
	}
	p := &Policy{Mode: ModeObserve, Secure: true, HTTPOnly: true, SameSite: "Lax", Exempt: map[string]Exempt{}}
	if s, has := m["mode"]; has {
		str, _ := s.(string)
		if str != ModeOff && str != ModeObserve && str != ModeEnforce {
			return nil, errors.New("cookies: mode é off, observe ou enforce")
		}
		p.Mode = str
	}
	for _, b := range []struct {
		k string
		v *bool
	}{{"secure", &p.Secure}, {"httpOnly", &p.HTTPOnly}} {
		if x, has := m[b.k]; has {
			bv, ok := x.(bool)
			if !ok {
				return nil, fmt.Errorf("cookies: %s é booleano", b.k)
			}
			*b.v = bv
		}
	}
	if x, has := m["sameSite"]; has {
		switch s, _ := x.(string); strings.ToLower(s) {
		case "lax":
			p.SameSite = "Lax"
		case "strict":
			p.SameSite = "Strict"
		case "keep":
			p.SameSite = ""
		default:
			return nil, errors.New("cookies: sameSite é lax, strict ou keep (None nunca é acrescentado)")
		}
	}
	if x, has := m["paths"]; has {
		l, ok := x.([]any)
		if !ok {
			return nil, errors.New("cookies: paths é lista")
		}
		for _, e := range l {
			s, ok := e.(string)
			if !ok || !strings.HasPrefix(s, "/") {
				return nil, errors.New("cookies: cada path começa com /")
			}
			p.Paths = append(p.Paths, s)
		}
	}
	if x, has := m["exempt"]; has {
		em, ok := x.(map[string]any)
		if !ok {
			return nil, errors.New("cookies: exempt é objeto nome → lista de atributos")
		}
		names := make([]string, 0, len(em))
		for n := range em {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			l, ok := em[n].([]any)
			if !ok || len(l) == 0 {
				return nil, fmt.Errorf("cookies: exempt.%s é lista não vazia", n)
			}
			var e Exempt
			for _, a := range l {
				switch s, _ := a.(string); s {
				case "secure":
					e.Secure = true
				case "httpOnly":
					e.HTTPOnly = true
				case "sameSite":
					e.SameSite = true
				default:
					return nil, fmt.Errorf("cookies: exempt.%s: atributo %v (secure, httpOnly, sameSite)", n, a)
				}
			}
			p.Exempt[n] = e
		}
	}
	return p, nil
}
