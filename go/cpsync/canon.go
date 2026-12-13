// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package cpsync

import (
	"errors"
	"sort"
	"strconv"
	"strings"
)

// MaxSafeInteger é o maior inteiro aceito no payload (±(2^53 − 1), RFC 8785 §3.2.2.3).
const MaxSafeInteger = 1<<53 - 1

var errCanonical = errors.New("cpsync: valor fora do JSON canônico restrito")

// Canonical escreve v (saída de jsonstrict: map[string]any, []any, string, int64, bool, nil) na forma canônica da
// RFC 8785 restrita do control-plane-sync §4.2: nomes ASCII ordenados, sem espaços, só inteiros seguros e strings
// escapadas como JSON.stringify. A CLI escreve os mesmos bytes.
func Canonical(v any) (string, error) {
	var b strings.Builder
	if err := writeCanon(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeCanon(b *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case int64:
		if x > MaxSafeInteger || x < -MaxSafeInteger {
			return errCanonical
		}
		b.WriteString(strconv.FormatInt(x, 10))
	case int:
		return writeCanon(b, int64(x))
	case string:
		quote(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanon(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		l := make([]any, len(x))
		for i, s := range x {
			l[i] = s
		}
		return writeCanon(b, l)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			for i := 0; i < len(k); i++ {
				if k[i] >= 0x80 {
					return errCanonical
				}
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			quote(b, k)
			b.WriteByte(':')
			if err := writeCanon(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default: // float64 e qualquer outro tipo
		return errCanonical
	}
	return nil
}

const hexdigits = "0123456789abcdef"

func quote(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexdigits[c>>4])
				b.WriteByte(hexdigits[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}
