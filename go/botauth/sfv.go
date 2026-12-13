// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package botauth

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// Leitura estrita do subconjunto de Structured Fields (RFC 9651) que o Web Bot Auth usa: dicionários cujos
// membros são item (string, bytes, inteiro, token, booleano) ou lista interna, com parâmetros. Qualquer desvio
// recusa o cabeçalho inteiro: na dúvida o pedido fica "não identificado", nunca identificado a mais.

var errSF = errors.New("botauth: structured field inválido")

type kind int

const (
	kString kind = iota
	kBytes
	kInt
	kToken
	kBool
)

type item struct {
	k   kind
	s   string // string, token
	b   []byte // bytes
	n   int64  // inteiro
	t   bool   // booleano
	par []param
}

type param struct {
	key string
	val item // sem parâmetros
}

type member struct {
	key   string
	inner bool   // lista interna
	list  []item // itens da lista interna
	it    item   // item simples
	par   []param
}

func isLC(c byte) bool    { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

type sfp struct {
	s string
	i int
}

func (p *sfp) sp() {
	for p.i < len(p.s) && p.s[p.i] == ' ' {
		p.i++
	}
}

func (p *sfp) ows() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *sfp) key() (string, error) {
	st := p.i
	if p.i >= len(p.s) || !(isLC(p.s[p.i]) || p.s[p.i] == '*') {
		return "", errSF
	}
	p.i++
	for p.i < len(p.s) {
		c := p.s[p.i]
		if !(isLC(c) || isDigit(c) || c == '_' || c == '-' || c == '.' || c == '*') {
			break
		}
		p.i++
	}
	return p.s[st:p.i], nil
}

func (p *sfp) bare() (item, error) {
	if p.i >= len(p.s) {
		return item{}, errSF
	}
	c := p.s[p.i]
	switch {
	case c == '"':
		p.i++
		var b strings.Builder
		for p.i < len(p.s) {
			c := p.s[p.i]
			p.i++
			switch {
			case c == '\\':
				if p.i >= len(p.s) || (p.s[p.i] != '"' && p.s[p.i] != '\\') {
					return item{}, errSF
				}
				b.WriteByte(p.s[p.i])
				p.i++
			case c == '"':
				return item{k: kString, s: b.String()}, nil
			case c < 0x20 || c > 0x7e:
				return item{}, errSF
			default:
				b.WriteByte(c)
			}
		}
		return item{}, errSF
	case c == ':':
		end := strings.IndexByte(p.s[p.i+1:], ':')
		if end < 0 {
			return item{}, errSF
		}
		raw := p.s[p.i+1 : p.i+1+end]
		p.i += end + 2
		v, err := base64.StdEncoding.Strict().DecodeString(raw)
		if err != nil {
			return item{}, errSF
		}
		return item{k: kBytes, b: v}, nil
	case c == '?':
		if p.i+1 >= len(p.s) || (p.s[p.i+1] != '0' && p.s[p.i+1] != '1') {
			return item{}, errSF
		}
		v := p.s[p.i+1] == '1'
		p.i += 2
		return item{k: kBool, t: v}, nil
	case c == '-' || isDigit(c):
		st := p.i
		if c == '-' {
			p.i++
		}
		for p.i < len(p.s) && isDigit(p.s[p.i]) {
			p.i++
		}
		if p.i < len(p.s) && p.s[p.i] == '.' { // decimal: nunca aparece aqui
			return item{}, errSF
		}
		digits := p.s[st:p.i]
		if len(strings.TrimPrefix(digits, "-")) == 0 || len(strings.TrimPrefix(digits, "-")) > 15 {
			return item{}, errSF
		}
		n, err := strconv.ParseInt(digits, 10, 64)
		if err != nil {
			return item{}, errSF
		}
		return item{k: kInt, n: n}, nil
	case c == '*' || (c >= 'A' && c <= 'Z') || isLC(c):
		st := p.i
		p.i++
		for p.i < len(p.s) {
			c := p.s[p.i]
			if c <= 0x20 || c >= 0x7f || strings.IndexByte(`"(),;<=>?@[\]{}`, c) >= 0 {
				break
			}
			p.i++
		}
		return item{k: kToken, s: p.s[st:p.i]}, nil
	}
	return item{}, errSF
}

func (p *sfp) params() ([]param, error) {
	var out []param
	seen := map[string]bool{}
	for p.i < len(p.s) && p.s[p.i] == ';' {
		p.i++
		p.sp()
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		v := item{k: kBool, t: true}
		if p.i < len(p.s) && p.s[p.i] == '=' {
			p.i++
			if v, err = p.bare(); err != nil {
				return nil, err
			}
		}
		if seen[k] { // repetido: o RFC fica com o último; aqui é ambíguo e recusa
			return nil, errSF
		}
		seen[k] = true
		out = append(out, param{k, v})
	}
	return out, nil
}

func (p *sfp) itemWithParams() (item, error) {
	it, err := p.bare()
	if err != nil {
		return it, err
	}
	it.par, err = p.params()
	return it, err
}

// parseDict lê um dicionário. Chave repetida recusa (ambíguo).
func parseDict(s string) ([]member, error) {
	p := &sfp{s: s}
	p.sp()
	var out []member
	seen := map[string]bool{}
	for p.i < len(p.s) {
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		m := member{key: k}
		if p.i < len(p.s) && p.s[p.i] == '=' {
			p.i++
			if p.i < len(p.s) && p.s[p.i] == '(' {
				p.i++
				m.inner = true
				for {
					p.sp()
					if p.i >= len(p.s) {
						return nil, errSF
					}
					if p.s[p.i] == ')' {
						p.i++
						break
					}
					it, err := p.itemWithParams()
					if err != nil {
						return nil, err
					}
					m.list = append(m.list, it)
					if p.i < len(p.s) && p.s[p.i] != ' ' && p.s[p.i] != ')' {
						return nil, errSF
					}
				}
				if m.par, err = p.params(); err != nil {
					return nil, err
				}
			} else {
				if m.it, err = p.itemWithParams(); err != nil {
					return nil, err
				}
			}
		} else {
			m.it = item{k: kBool, t: true}
			if m.it.par, err = p.params(); err != nil {
				return nil, err
			}
		}
		if seen[k] {
			return nil, errSF
		}
		seen[k] = true
		out = append(out, m)
		p.ows()
		if p.i >= len(p.s) {
			return out, nil
		}
		if p.s[p.i] != ',' {
			return nil, errSF
		}
		p.i++
		p.ows()
		if p.i >= len(p.s) { // vírgula no fim
			return nil, errSF
		}
	}
	return nil, errSF
}

// parseString lê um cabeçalho que é um único sf-string sem parâmetros (forma antiga do Signature-Agent).
func parseString(s string) (string, error) {
	p := &sfp{s: strings.Trim(s, " ")}
	it, err := p.bare()
	if err != nil || it.k != kString || p.i != len(p.s) {
		return "", errSF
	}
	return it.s, nil
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (it item) serialize() string {
	var b strings.Builder
	switch it.k {
	case kString:
		b.WriteString(quote(it.s))
	case kBytes:
		b.WriteString(":" + base64.StdEncoding.EncodeToString(it.b) + ":")
	case kInt:
		b.WriteString(strconv.FormatInt(it.n, 10))
	case kToken:
		b.WriteString(it.s)
	case kBool:
		if it.t {
			b.WriteString("?1")
		} else {
			b.WriteString("?0")
		}
	}
	b.WriteString(serializeParams(it.par))
	return b.String()
}

func serializeParams(ps []param) string {
	var b strings.Builder
	for _, p := range ps {
		b.WriteString(";" + p.key)
		if p.val.k == kBool && p.val.t {
			continue
		}
		b.WriteString("=" + p.val.serialize())
	}
	return b.String()
}

// serializeInner é a lista interna com parâmetros na forma canônica (RFC 9651 4.1.1.1): é o valor de
// @signature-params na base da assinatura.
func serializeInner(m member) string {
	parts := make([]string, len(m.list))
	for i, it := range m.list {
		parts[i] = it.serialize()
	}
	return "(" + strings.Join(parts, " ") + ")" + serializeParams(m.par)
}

func paramOf(ps []param, k string) (item, bool) {
	for _, p := range ps {
		if p.key == k {
			return p.val, true
		}
	}
	return item{}, false
}
