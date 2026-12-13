// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package bsig

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// Leitura estrita e mínima dos campos estruturados (RFC 8941) que a assinatura usa: um dicionário com UM membro,
// cujo valor é uma lista interna de strings com parâmetros (Signature-Input) ou uma sequência de bytes (Signature,
// Content-Digest). Qualquer forma fora disso é recusada: o SW do Possessio só produz a forma canônica, e aceitar
// variações abriria espaço para confusão entre o que o gate lê e o que o backend lê (BK-BS12).

var errSyntax = errors.New("campo estruturado malformado")

// maxField limita o tamanho de cada cabeçalho lido (BK-BS12).
const maxField = 2048

// param é um parâmetro de item: inteiro, string ou token.
type param struct {
	key   string
	str   string
	num   int64
	isNum bool
}

// innerList é ("a" "b");k=v;...
type innerList struct {
	items  []string
	params []param
}

func isLCAlpha(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool   { return c >= '0' && c <= '9' }

// parseKey lê uma chave sf (lcalpha / "*" seguido de lcalpha, dígito, _ - . *).
func parseKey(s string, i int) (string, int, error) {
	if i >= len(s) || !(isLCAlpha(s[i]) || s[i] == '*') {
		return "", i, errSyntax
	}
	j := i + 1
	for j < len(s) && (isLCAlpha(s[j]) || isDigit(s[j]) || strings.IndexByte("_-.*", s[j]) >= 0) {
		j++
	}
	return s[i:j], j, nil
}

// parseString lê "..." com os escapes \" e \\, só ASCII visível e espaço.
func parseString(s string, i int) (string, int, error) {
	if i >= len(s) || s[i] != '"' {
		return "", i, errSyntax
	}
	var b strings.Builder
	for j := i + 1; j < len(s); j++ {
		c := s[j]
		switch {
		case c == '\\':
			if j+1 >= len(s) || (s[j+1] != '"' && s[j+1] != '\\') {
				return "", j, errSyntax
			}
			j++
			b.WriteByte(s[j])
		case c == '"':
			return b.String(), j + 1, nil
		case c < 0x20 || c > 0x7e:
			return "", j, errSyntax
		default:
			b.WriteByte(c)
		}
	}
	return "", len(s), errSyntax
}

// parseParams lê ;k=v repetidos. Só inteiro e string; chave repetida é recusada (a RFC manda ficar com a última, e
// isso deixaria dois leitores discordarem).
func parseParams(s string, i int) ([]param, int, error) {
	var out []param
	seen := map[string]bool{}
	for i < len(s) && s[i] == ';' {
		i++
		k, j, err := parseKey(s, i)
		if err != nil {
			return nil, j, err
		}
		if seen[k] {
			return nil, j, errSyntax
		}
		seen[k] = true
		if j >= len(s) || s[j] != '=' {
			return nil, j, errSyntax // booleano implícito não é usado aqui
		}
		j++
		p := param{key: k}
		switch {
		case j < len(s) && s[j] == '"':
			p.str, j, err = parseString(s, j)
			if err != nil {
				return nil, j, err
			}
		case j < len(s) && isDigit(s[j]):
			e := j
			for e < len(s) && isDigit(s[e]) && e-j < 15 {
				e++
			}
			if e < len(s) && isDigit(s[e]) {
				return nil, e, errSyntax
			}
			n, perr := strconv.ParseInt(s[j:e], 10, 64)
			if perr != nil {
				return nil, e, errSyntax
			}
			p.num, p.isNum, j = n, true, e
		default:
			return nil, j, errSyntax
		}
		out = append(out, p)
		i = j
	}
	return out, i, nil
}

// singleMember separa "label=valor" de um dicionário com exatamente um membro.
func singleMember(v string) (label, rest string, err error) {
	if len(v) == 0 || len(v) > maxField {
		return "", "", errSyntax
	}
	v = strings.Trim(v, " ")
	k, j, err := parseKey(v, 0)
	if err != nil || j >= len(v) || v[j] != '=' {
		return "", "", errSyntax
	}
	return k, v[j+1:], nil
}

// parseSignatureInput lê `label=("c1" "c2");created=..;...`.
func parseSignatureInput(v string) (string, innerList, error) {
	label, s, err := singleMember(v)
	if err != nil {
		return "", innerList{}, err
	}
	if len(s) == 0 || s[0] != '(' {
		return "", innerList{}, errSyntax
	}
	var l innerList
	i := 1
	seen := map[string]bool{}
	for {
		if i >= len(s) {
			return "", innerList{}, errSyntax
		}
		if s[i] == ')' {
			i++
			break
		}
		if len(l.items) > 0 {
			if s[i] != ' ' {
				return "", innerList{}, errSyntax
			}
			i++
		}
		var it string
		it, i, err = parseString(s, i)
		if err != nil {
			return "", innerList{}, err
		}
		if it == "" || seen[it] || len(l.items) >= 16 {
			return "", innerList{}, errSyntax
		}
		seen[it] = true
		// componente com parâmetros (;sf, ;key, ;req) não é aceito
		if i < len(s) && s[i] == ';' {
			return "", innerList{}, errSyntax
		}
		l.items = append(l.items, it)
	}
	l.params, i, err = parseParams(s, i)
	if err != nil {
		return "", innerList{}, err
	}
	if i != len(s) {
		return "", innerList{}, errSyntax // um membro só
	}
	return label, l, nil
}

// parseByteSeq lê `label=:base64:` e devolve os bytes.
func parseByteSeq(v string) (string, []byte, error) {
	label, s, err := singleMember(v)
	if err != nil {
		return "", nil, err
	}
	if len(s) < 2 || s[0] != ':' || s[len(s)-1] != ':' {
		return "", nil, errSyntax
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s[1 : len(s)-1])
	if err != nil {
		return "", nil, errSyntax
	}
	return label, b, nil
}

// serializeString devolve a sf-string com escapes.
func serializeString(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

// serialize devolve a lista interna na forma canônica (RFC 9421 §2.3, @signature-params).
func (l innerList) serialize() string {
	var b strings.Builder
	b.WriteByte('(')
	for i, it := range l.items {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(serializeString(it))
	}
	b.WriteByte(')')
	for _, p := range l.params {
		b.WriteByte(';')
		b.WriteString(p.key)
		b.WriteByte('=')
		if p.isNum {
			b.WriteString(strconv.FormatInt(p.num, 10))
		} else {
			b.WriteString(serializeString(p.str))
		}
	}
	return b.String()
}
