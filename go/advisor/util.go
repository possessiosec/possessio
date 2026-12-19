// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"

	"possessiosec.com/possessio/go/flow"
)

// marshal escreve JSON de saída (dado que a suíte monta, nunca entrada lida): chaves em ordem, sem escapar HTML.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func marshalIndent(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

// Shape é a forma de um valor no nível shape (BK-LLM20): tipo, classes de caractere e tamanho, nunca o valor.
func Shape(v string) string {
	if v == "" {
		return "empty"
	}
	if _, err := strconv.ParseInt(v, 10, 64); err == nil {
		return "int len=" + strconv.Itoa(len(v))
	}
	var cls []string
	var letter, digit, space, punct, syntax, other bool
	for _, r := range v {
		switch {
		case unicode.IsLetter(r):
			letter = true
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsSpace(r):
			space = true
		case strings.ContainsRune("$%{}<>;|`\\[]^~=*", r):
			syntax = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			punct = true
		default:
			other = true
		}
	}
	for _, c := range []struct {
		on   bool
		name string
	}{{letter, "letter"}, {digit, "digit"}, {space, "space"}, {punct, "punct"}, {syntax, "syntax"}, {other, "other"}} {
		if c.on {
			cls = append(cls, c.name)
		}
	}
	return "str " + strings.Join(cls, ",") + " len=" + strconv.Itoa(len(v))
}

// RouteKey é a rota com identificadores apagados, como o sinal de caminho faz (BK-F31).
func RouteKey(method, path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return flow.Step(flow.Event{Method: strings.ToUpper(method), Path: path})
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }
