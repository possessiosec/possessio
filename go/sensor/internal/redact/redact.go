// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package redact removes secrets from a log line before it leaves the host
// (BK-N33). It keeps names and replaces values with Mask.
package redact

import (
	"net/url"
	"regexp"
	"strings"
)

// Mask replaces every redacted value.
const Mask = "[REDACTED]"

var (
	header = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|set-cookie|cookie|dpop|x-api-key|x-auth-token|api-key)(\s*[:=]\s*)("[^"]*"|[^\r\n]*)`)
	// param pega qualquer nome=valor; o nome é decodificado (percent-encoding) e comparado em sensitive.
	param = regexp.MustCompile(`(?i)([?&;\s,]|^)([a-z0-9_.\-\[\]%]+)=([^&\s"';,]+)`)
	// jsonKV pega "chave": valor de log em JSON (log_format escape=json); valor string (com escapes) ou número.
	jsonKV = regexp.MustCompile(`("(?:[^"\\]|\\.)*")(\s*:\s*)("(?:[^"\\]|\\.)*"|-?[0-9][0-9.eE+\-]*)`)
	jwt    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
	card   = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
	cpfFmt = regexp.MustCompile(`\b\d{3}\.\d{3}\.\d{3}-\d{2}\b`)
	cpfRaw = regexp.MustCompile(`\b\d{11}\b`)
)

// paramWords são os pedaços de nome de parâmetro sensível; headerWords somam
// os cabeçalhos que, em JSON, viram chaves como http_cookie ou http_dpop.
var (
	paramWords  = []string{"pass", "pwd", "secret", "token", "key", "session", "auth", "code"}
	headerWords = []string{"cookie", "dpop"}
)

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// sensitive diz se o nome de parâmetro, já decodificado, é de segredo.
func sensitive(name string) bool {
	if d, err := url.QueryUnescape(name); err == nil {
		name = d
	}
	return containsAny(strings.ToLower(name), paramWords)
}

// sensitiveKey diz se a chave JSON (sem aspas) é de cabeçalho ou parâmetro sensível.
func sensitiveKey(key string) bool {
	k := strings.ToLower(key)
	return containsAny(k, paramWords) || containsAny(k, headerWords)
}

// Line returns s with secrets replaced.
func Line(s string) string {
	s = jsonKV.ReplaceAllStringFunc(s, func(m string) string {
		g := jsonKV.FindStringSubmatch(m)
		if !sensitiveKey(g[1][1 : len(g[1])-1]) {
			return m
		}
		return g[1] + g[2] + `"` + Mask + `"`
	})
	s = header.ReplaceAllStringFunc(s, func(m string) string {
		g := header.FindStringSubmatch(m)
		if len(g[3]) > 0 && g[3][0] == '"' {
			return g[1] + g[2] + `"` + Mask + `"`
		}
		return g[1] + g[2] + Mask
	})
	s = param.ReplaceAllStringFunc(s, func(m string) string {
		g := param.FindStringSubmatch(m)
		if !sensitive(g[2]) {
			return m
		}
		return g[1] + g[2] + "=" + Mask
	})
	s = jwt.ReplaceAllString(s, Mask)
	s = card.ReplaceAllStringFunc(s, func(m string) string {
		if luhn(digits(m)) {
			return Mask
		}
		return m
	})
	s = cpfFmt.ReplaceAllString(s, Mask)
	s = cpfRaw.ReplaceAllStringFunc(s, func(m string) string {
		if cpfValid(m) {
			return Mask
		}
		return m
	})
	return s
}

func digits(s string) []int {
	var d []int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			d = append(d, int(c-'0'))
		}
	}
	return d
}

func luhn(d []int) bool {
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	sum := 0
	for i := 0; i < len(d); i++ {
		v := d[len(d)-1-i]
		if i%2 == 1 {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum%10 == 0
}

func cpfValid(s string) bool {
	d := digits(s)
	if len(d) != 11 {
		return false
	}
	same := true
	for _, v := range d[1:] {
		if v != d[0] {
			same = false
		}
	}
	if same {
		return false
	}
	for _, n := range []int{9, 10} {
		sum := 0
		for i := 0; i < n; i++ {
			sum += d[i] * (n + 1 - i)
		}
		r := sum * 10 % 11
		if r == 10 {
			r = 0
		}
		if r != d[n] {
			return false
		}
	}
	return true
}
