// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package norm é a normalização de caminho da história do aparelho (device-history.md §1.1, BK-DH02), sem
// dependências: o gate a usa para o feed de histórico e a história a aplica de novo.
package norm

import (
	"regexp"
	"sort"
	"strings"
)

var (
	segRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.~-]{0,31}$`)
	hexRe  = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	nameRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,64}$`)
)

func keepSegment(s string) bool {
	if !segRe.MatchString(s) {
		return false
	}
	if len(s) >= 8 && hexRe.MatchString(s) {
		return false
	}
	return !(len(s) >= 6 && strings.ContainsAny(s, "0123456789"))
}

// Path devolve o caminho com identificadores apagados e os nomes dos parâmetros da query, nunca valores
// (BK-DH02). Idempotente.
func Path(path string, names []string) string {
	out := []string{"#"}
	if strings.HasPrefix(path, "/") {
		segs := strings.Split(path[1:], "/")
		out = make([]string, 0, len(segs))
		for i, s := range segs {
			if i == 32 {
				out = append(out, "#")
				break
			}
			switch {
			case s == "":
				out = append(out, "")
			case keepSegment(s):
				out = append(out, s)
			default:
				out = append(out, "#")
			}
		}
	}
	set := map[string]bool{}
	for _, n := range names {
		if nameRe.MatchString(n) {
			set[n] = true
		} else {
			set["#"] = true
		}
	}
	sorted := make([]string, 0, len(set))
	for n := range set {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	if len(sorted) > 16 {
		sorted = sorted[:16]
	}
	// no máximo 512 bytes: saem nomes do fim, depois segmentos do fim, e o último que fica vira "#"; a saída
	// continua idempotente
	for len(compose(out, sorted)) > 512 && len(sorted) > 0 {
		sorted = sorted[:len(sorted)-1]
	}
	for len(compose(out, sorted)) > 512 && len(out) > 1 {
		out = out[:len(out)-1]
		out[len(out)-1] = "#"
	}
	return compose(out, sorted)
}

func compose(segs, names []string) string {
	r := "/" + strings.Join(segs, "/")
	if len(names) > 0 {
		r += " ?" + strings.Join(names, ",")
	}
	return r
}

// Split separa a saída de Path em caminho e nomes.
func Split(s string) (string, []string) {
	p, q, ok := strings.Cut(s, " ?")
	if !ok || q == "" {
		return s, nil
	}
	return p, strings.Split(q, ",")
}

// QueryNames devolve os nomes dos parâmetros de uma query crua (sem valores).
func QueryNames(rawQuery string) []string {
	var out []string
	for _, kv := range strings.Split(rawQuery, "&") {
		if kv == "" {
			continue
		}
		n, _, _ := strings.Cut(kv, "=")
		out = append(out, n)
	}
	return out
}

// FeedLine é a linha que o gate escreve (BK-DH19).
func FeedLine(rid, path string, params []string) string {
	var b strings.Builder
	b.WriteString(`{"v":1,"rid":`)
	b.WriteString(Quote(rid))
	b.WriteString(`,"path":`)
	b.WriteString(Quote(path))
	b.WriteString(`,"params":[`)
	for i, p := range params {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(Quote(p))
	}
	b.WriteString("]}")
	return b.String()
}

// Quote escreve s como string JSON.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte("0123456789abcdef"[r>>4])
			b.WriteByte("0123456789abcdef"[r&0xf])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
