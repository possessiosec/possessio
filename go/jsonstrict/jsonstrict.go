// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package jsonstrict é o parser JSON estrito para entrada de segurança (JOSE, RFC 8259 + RFC 7515 §5.2).
// Recusa membros duplicados, dados após o valor, números com zero à
// esquerda, surrogates soltos, UTF-8 inválido e aninhamento acima de 16 níveis. Inteiros viram int64;
// frações e expoentes, float64. Objetos são map[string]any, listas []any. Nunca usa encoding/json (S-0015 §9).
package jsonstrict

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxDepth é o aninhamento máximo aceito.
const MaxDepth = 16

// ErrInvalid é devolvido para qualquer entrada recusada; a mensagem nunca traz a entrada.
var ErrInvalid = errors.New("jsonstrict: JSON inválido")

type parser struct {
	s string
	i int
}

// ParseObject lê exatamente um objeto JSON. UTF-8 inválido é recusado, nunca trocado por U+FFFD.
func ParseObject(text string) (map[string]any, error) {
	if !utf8.ValidString(text) {
		return nil, ErrInvalid
	}
	p := parser{s: text}
	p.ws()
	if p.peek() != '{' {
		return nil, ErrInvalid
	}
	v, err := p.whole()
	if err != nil {
		return nil, err
	}
	return v.(map[string]any), nil
}

// ParseValue lê exatamente um valor JSON de qualquer tipo (objeto, lista, texto, número, true, false, null), com
// as mesmas recusas de ParseObject. É para corpos de pedido, que podem ter uma lista ou um escalar no topo.
func ParseValue(text string) (any, error) {
	if !utf8.ValidString(text) {
		return nil, ErrInvalid
	}
	p := parser{s: text}
	p.ws()
	return p.whole()
}

// whole lê um valor e recusa qualquer coisa depois dele além de espaço.
func (p *parser) whole() (any, error) {
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.s) {
		return nil, ErrInvalid
	}
	return v, nil
}

func (p *parser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *parser) ws() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) expect(c byte) error {
	if p.peek() != c || p.i >= len(p.s) {
		return ErrInvalid
	}
	p.i++
	return nil
}

func (p *parser) value(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, ErrInvalid
	}
	p.ws()
	switch c := p.peek(); {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.str()
	case c == 't':
		return true, p.literal("true")
	case c == 'f':
		return false, p.literal("false")
	case c == 'n':
		return nil, p.literal("null")
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return nil, ErrInvalid
	}
}

func (p *parser) object(depth int) (any, error) {
	if err := p.expect('{'); err != nil {
		return nil, err
	}
	m := map[string]any{}
	p.ws()
	if p.peek() == '}' {
		p.i++
		return m, nil
	}
	for {
		p.ws()
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		p.ws()
		if err := p.expect(':'); err != nil {
			return nil, err
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if _, dup := m[k]; dup {
			return nil, ErrInvalid
		}
		m[k] = v
		p.ws()
		if p.peek() == ',' {
			p.i++
			continue
		}
		if err := p.expect('}'); err != nil {
			return nil, err
		}
		return m, nil
	}
}

func (p *parser) array(depth int) (any, error) {
	if err := p.expect('['); err != nil {
		return nil, err
	}
	l := []any{}
	p.ws()
	if p.peek() == ']' {
		p.i++
		return l, nil
	}
	for {
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		l = append(l, v)
		p.ws()
		if p.peek() == ',' {
			p.i++
			continue
		}
		if err := p.expect(']'); err != nil {
			return nil, err
		}
		return l, nil
	}
}

func hexVal(h byte) int {
	switch {
	case h >= '0' && h <= '9':
		return int(h - '0')
	case h >= 'a' && h <= 'f':
		return int(h-'a') + 10
	case h >= 'A' && h <= 'F':
		return int(h-'A') + 10
	}
	return -1
}

// str lê uma string; trabalha em unidades UTF-16 nos escapes \u e recusa surrogates soltos.
func (p *parser) str() (string, error) {
	if err := p.expect('"'); err != nil {
		return "", err
	}
	// caminho rápido: sem escapes
	start := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '"' {
			out := p.s[start:p.i]
			p.i++
			return out, nil
		}
		if c < 0x20 {
			return "", ErrInvalid
		}
		if c == '\\' {
			break
		}
		p.i++
	}
	var b strings.Builder
	b.WriteString(p.s[start:p.i])
	var pendingHigh rune = -1
	flushHigh := func() bool { return pendingHigh < 0 }
	for {
		if p.i >= len(p.s) {
			return "", ErrInvalid
		}
		c := p.s[p.i]
		p.i++
		if c == '"' {
			if !flushHigh() {
				return "", ErrInvalid
			}
			return b.String(), nil
		}
		if c < 0x20 {
			return "", ErrInvalid
		}
		if c != '\\' {
			if !flushHigh() {
				return "", ErrInvalid
			}
			b.WriteByte(c)
			continue
		}
		if p.i >= len(p.s) {
			return "", ErrInvalid
		}
		e := p.s[p.i]
		p.i++
		var r rune
		switch e {
		case '"':
			r = '"'
		case '\\':
			r = '\\'
		case '/':
			r = '/'
		case 'b':
			r = '\b'
		case 'f':
			r = '\f'
		case 'n':
			r = '\n'
		case 'r':
			r = '\r'
		case 't':
			r = '\t'
		case 'u':
			if p.i+4 > len(p.s) {
				return "", ErrInvalid
			}
			code := 0
			for k := p.i; k < p.i+4; k++ {
				d := hexVal(p.s[k])
				if d < 0 {
					return "", ErrInvalid
				}
				code = code*16 + d
			}
			p.i += 4
			u := rune(code)
			switch {
			case utf16.IsSurrogate(u) && u < 0xDC00: // alto
				if pendingHigh >= 0 {
					return "", ErrInvalid
				}
				pendingHigh = u
				continue
			case utf16.IsSurrogate(u): // baixo
				if pendingHigh < 0 {
					return "", ErrInvalid
				}
				b.WriteRune(utf16.DecodeRune(pendingHigh, u))
				pendingHigh = -1
				continue
			}
			r = u
		default:
			return "", ErrInvalid
		}
		if !flushHigh() {
			return "", ErrInvalid
		}
		b.WriteRune(r)
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *parser) number() (any, error) {
	start := p.i
	if p.peek() == '-' {
		p.i++
	}
	switch {
	case p.peek() == '0':
		p.i++
		if isDigit(p.peek()) {
			return nil, ErrInvalid
		}
	case isDigit(p.peek()):
		for isDigit(p.peek()) {
			p.i++
		}
	default:
		return nil, ErrInvalid
	}
	integral := true
	if p.peek() == '.' {
		integral = false
		p.i++
		if !isDigit(p.peek()) {
			return nil, ErrInvalid
		}
		for isDigit(p.peek()) {
			p.i++
		}
	}
	if p.peek() == 'e' || p.peek() == 'E' {
		integral = false
		p.i++
		if p.peek() == '+' || p.peek() == '-' {
			p.i++
		}
		if !isDigit(p.peek()) {
			return nil, ErrInvalid
		}
		for isDigit(p.peek()) {
			p.i++
		}
	}
	n := p.s[start:p.i]
	if integral {
		v, err := strconv.ParseInt(n, 10, 64)
		if err != nil {
			return nil, ErrInvalid
		}
		return v, nil
	}
	f, err := strconv.ParseFloat(n, 64)
	if err != nil {
		// expoente grande vira ±Infinity, sem erro
		var ne *strconv.NumError
		if errors.As(err, &ne) && ne.Err == strconv.ErrRange {
			return f, nil
		}
		return nil, ErrInvalid
	}
	return f, nil
}

func (p *parser) literal(word string) error {
	if !strings.HasPrefix(p.s[p.i:], word) {
		return ErrInvalid
	}
	p.i += len(word)
	return nil
}
