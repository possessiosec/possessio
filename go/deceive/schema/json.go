// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package schema aprende o esquema das respostas da aplicação (BK-V20): nomes, tipos, formatos, tamanhos,
// códigos categóricos e paginação, do OpenAPI ou da forma das respostas em monitor. Valor nenhum é guardado.
// O aprendizado roda no gate; só o esquema vai para a zona de deception (BK-V12).
package schema

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Object é um objeto JSON que guarda a ordem das chaves.
type Object struct {
	Keys []string
	vals map[string]any
}

// NewObject cria um objeto vazio.
func NewObject() *Object { return &Object{vals: map[string]any{}} }

// Get devolve o valor da chave (nil se ausente ou null).
func (o *Object) Get(k string) any { return o.vals[k] }

// Has diz se a chave existe.
func (o *Object) Has(k string) bool { _, ok := o.vals[k]; return ok }

// Set grava a chave, mantendo a posição se já existir.
func (o *Object) Set(k string, v any) {
	if _, ok := o.vals[k]; !ok {
		o.Keys = append(o.Keys, k)
	}
	o.vals[k] = v
}

const maxDepth = 64

// ParseJSON é o parser estrito exigido pelo S-0015 §7 (nunca encoding/json em entrada de segurança): recusa
// chave repetida, UTF-8 inválido, surrogate solto, número fora da gramática, caractere de controle em texto,
// aninhamento acima de 64 e dado depois do fim. Objeto vira *Object, número vira int64 ou float64, null vira nil.
func ParseJSON(b []byte) (any, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("invalid JSON: not UTF-8")
	}
	p := &parser{s: string(b)}
	p.ws()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.s) {
		return nil, p.err("trailing data")
	}
	return v, nil
}

type parser struct {
	s string
	i int
}

func (p *parser) err(what string) error { return fmt.Errorf("invalid JSON at %d: %s", p.i, what) }

func (p *parser) ws() {
	for p.i < len(p.s) && strings.IndexByte(" \t\r\n", p.s[p.i]) >= 0 {
		p.i++
	}
}

func (p *parser) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, p.err("too deep")
	}
	if p.i >= len(p.s) {
		return nil, p.err("unexpected end")
	}
	switch c := p.s[p.i]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.str()
	case strings.HasPrefix(p.s[p.i:], "true"):
		p.i += 4
		return true, nil
	case strings.HasPrefix(p.s[p.i:], "false"):
		p.i += 5
		return false, nil
	case strings.HasPrefix(p.s[p.i:], "null"):
		p.i += 4
		return nil, nil
	default:
		return p.number()
	}
}

func (p *parser) object(depth int) (any, error) {
	o := NewObject()
	p.i++
	p.ws()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return o, nil
	}
	for {
		p.ws()
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, p.err("expected key")
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		if o.Has(k) {
			return nil, p.err("duplicate key " + strconv.Quote(k))
		}
		p.ws()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, p.err("expected :")
		}
		p.i++
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		o.Set(k, v)
		p.ws()
		if p.i >= len(p.s) {
			return nil, p.err("unexpected end")
		}
		c := p.s[p.i]
		p.i++
		if c == '}' {
			return o, nil
		}
		if c != ',' {
			return nil, p.err("expected , or }")
		}
	}
}

func (p *parser) array(depth int) (any, error) {
	l := []any{}
	p.i++
	p.ws()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return l, nil
	}
	for {
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		l = append(l, v)
		p.ws()
		if p.i >= len(p.s) {
			return nil, p.err("unexpected end")
		}
		c := p.s[p.i]
		p.i++
		if c == ']' {
			return l, nil
		}
		if c != ',' {
			return nil, p.err("expected , or ]")
		}
	}
}

func (p *parser) hex4() (rune, error) {
	if p.i+4 > len(p.s) {
		return 0, p.err("bad escape")
	}
	v, err := strconv.ParseUint(p.s[p.i:p.i+4], 16, 16)
	if err != nil || v > 0xFFFF {
		return 0, p.err("bad escape")
	}
	p.i += 4
	return rune(v), nil
}

func (p *parser) str() (string, error) {
	p.i++
	var b strings.Builder
	for {
		if p.i >= len(p.s) {
			return "", p.err("unterminated string")
		}
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), nil
		case c < 0x20:
			return "", p.err("control character in string")
		case c != '\\':
			b.WriteByte(c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.s) {
			return "", p.err("bad escape")
		}
		e := p.s[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			b.WriteByte(e)
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'u':
			r, err := p.hex4()
			if err != nil {
				return "", err
			}
			if utf16.IsSurrogate(r) {
				if r >= 0xDC00 || !strings.HasPrefix(p.s[p.i:], "\\u") {
					return "", p.err("lone surrogate")
				}
				p.i += 2
				r2, err := p.hex4()
				if err != nil {
					return "", err
				}
				r = utf16.DecodeRune(r, r2)
				if r == utf8.RuneError {
					return "", p.err("lone surrogate")
				}
			}
			b.WriteRune(r)
		default:
			return "", p.err("bad escape")
		}
	}
}

func (p *parser) number() (any, error) {
	start := p.i
	if p.i < len(p.s) && p.s[p.i] == '-' {
		p.i++
	}
	digits := func() int {
		n := 0
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
			n++
		}
		return n
	}
	intStart := p.i
	n := digits()
	if n == 0 || (n > 1 && p.s[intStart] == '0') {
		return nil, p.err("bad number")
	}
	isInt := true
	if p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		isInt = false
		if digits() == 0 {
			return nil, p.err("bad number")
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		p.i++
		isInt = false
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if digits() == 0 {
			return nil, p.err("bad number")
		}
	}
	text := p.s[start:p.i]
	if isInt {
		if v, err := strconv.ParseInt(text, 10, 64); err == nil {
			return v, nil
		}
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsInf(f, 0) {
		return nil, p.err("bad number")
	}
	return f, nil
}

// WriteJSON escreve o valor (tipos do ParseJSON, mais map[string]any e int).
func WriteJSON(v any) (string, error) {
	var b strings.Builder
	if err := write(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

// MustJSON é WriteJSON para valores que o próprio módulo montou.
func MustJSON(v any) string {
	s, err := WriteJSON(v)
	if err != nil {
		panic(err)
	}
	return s
}

func write(b *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case string:
		quote(b, x)
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return errors.New("not a JSON number")
		}
		s := strconv.FormatFloat(x, 'g', -1, 64)
		if !strings.ContainsAny(s, ".e") {
			s += ".0"
		}
		b.WriteString(s)
	case *Object:
		b.WriteByte('{')
		for i, k := range x.Keys {
			if i > 0 {
				b.WriteByte(',')
			}
			quote(b, k)
			b.WriteByte(':')
			if err := write(b, x.vals[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		l := make([]any, len(x))
		for i, s := range x {
			l[i] = s
		}
		return write(b, l)
	default:
		return fmt.Errorf("cannot write %T", v)
	}
	return nil
}

func quote(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}
