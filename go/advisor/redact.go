// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/telemetry"
)

// MaxValueBytes é o maior valor que passa redigido; acima disso vira marcador (BK-LLM21).
const MaxValueBytes = 256

// Marcadores estáveis do redator.
const (
	MarkEmail  = "[EMAIL]"
	MarkCPF    = "[CPF]"
	MarkCNPJ   = "[CNPJ]"
	MarkCard   = "[CARD]"
	MarkSecret = "[SECRET]"
	MarkLong   = "[LONG]"
	MarkBody   = "[BODY OMITTED]"
)

var (
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}`)
	jwtRe    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(\.[A-Za-z0-9_-]*)?`)
	digitRun = regexp.MustCompile(`[0-9][0-9 .\-/]{9,22}[0-9]`)
	longTok  = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)
	ipv4Re   = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	ipv6Re   = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}\b`)
	keyLike  = regexp.MustCompile(`(?i)\b(sk|pk|rk|ak|ghp|gho|xox[abp]|AKIA|AIza)[A-Za-z0-9_-]{8,}`)
)

// Redactor troca dado pessoal e segredo por marcador antes de qualquer envio. Endereços viram pseudônimo com a
// chave da instalação (BK-LLM22). Não guarda nada.
type Redactor struct{ key []byte }

// NewRedactor exige a chave de pseudônimo da telemetria (pelo menos 32 bytes).
func NewRedactor(pseudoKey []byte) (*Redactor, error) {
	if len(pseudoKey) < telemetry.MinKeyBytes {
		return nil, cfgErr("chave de pseudônimo curta")
	}
	return &Redactor{key: append([]byte(nil), pseudoKey...)}, nil
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func cpfOK(d string) bool {
	if len(d) != 11 || strings.Count(d, d[:1]) == 11 {
		return false
	}
	for _, n := range []int{9, 10} {
		s := 0
		for i := 0; i < n; i++ {
			s += int(d[i]-'0') * (n + 1 - i)
		}
		v := s * 10 % 11 % 10
		if v != int(d[n]-'0') {
			return false
		}
	}
	return true
}

func cnpjOK(d string) bool {
	if len(d) != 14 || strings.Count(d, d[:1]) == 14 {
		return false
	}
	w1 := []int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	w2 := append([]int{6}, w1...)
	for k, w := range [][]int{w1, w2} {
		s := 0
		for i, x := range w {
			s += int(d[i]-'0') * x
		}
		v := 11 - s%11
		if v >= 10 {
			v = 0
		}
		if v != int(d[12+k]-'0') {
			return false
		}
	}
	return true
}

func luhn(d string) bool {
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	s, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		s += n
		alt = !alt
	}
	return s%10 == 0
}

// Text redige um texto livre.
func (r *Redactor) Text(s string) string {
	if !utf8.ValidString(s) {
		return MarkSecret
	}
	if telemetry.LooksSecret(s) {
		return MarkSecret
	}
	s = jwtRe.ReplaceAllString(s, MarkSecret)
	s = keyLike.ReplaceAllString(s, MarkSecret)
	s = emailRe.ReplaceAllString(s, MarkEmail)
	s = digitRun.ReplaceAllStringFunc(s, func(m string) string {
		d := onlyDigits(m)
		switch {
		case cpfOK(d):
			return MarkCPF
		case cnpjOK(d):
			return MarkCNPJ
		case luhn(d):
			return MarkCard
		}
		return m
	})
	s = ipv4Re.ReplaceAllStringFunc(s, r.addr)
	s = ipv6Re.ReplaceAllStringFunc(s, r.addr)
	s = longTok.ReplaceAllStringFunc(s, func(m string) string {
		// Hash, chave ou token: só fica se for palavra comum longa (letras só, sem dígito).
		if strings.IndexFunc(m, func(c rune) bool { return c >= '0' && c <= '9' }) < 0 && !strings.ContainsAny(m, "+/=_-") {
			return m
		}
		return MarkSecret
	})
	if len(s) > MaxValueBytes {
		return MarkLong
	}
	return s
}

func (r *Redactor) addr(m string) string {
	a, err := netip.ParseAddr(m)
	if err != nil {
		return m
	}
	return telemetry.Pseudonym(r.key, "addr", a.String())
}

// Pseudo devolve o pseudônimo de um valor de identificador (endereço, sujeito, sessão).
func (r *Redactor) Pseudo(kind, v string) string { return telemetry.Pseudonym(r.key, kind, v) }

// sensitiveHeader: valor nunca sai, nem redigido.
var sensitiveHeader = map[string]bool{"authorization": true, "cookie": true, "set-cookie": true, "proxy-authorization": true,
	"dpop": true, "x-api-key": true, "x-forwarded-for": true, "x-real-ip": true, "forwarded": true, "x-client-cert": true,
	"x-forwarded-client-cert": true, "possessio-l7-cert": true}

// Header redige um cabeçalho: os de credencial e de endereço viram marcador.
func (r *Redactor) Header(name, value string) (string, string) {
	n := strings.ToLower(name)
	if sensitiveHeader[n] || strings.Contains(n, "token") || strings.Contains(n, "secret") || strings.Contains(n, "session") {
		return n, MarkSecret
	}
	return n, r.Text(value)
}

// Target redige alvo de pedido: caminho mantido (com texto redigido) e cada valor de query redigido.
func (r *Redactor) Target(t string) string {
	path, q, has := strings.Cut(t, "?")
	path = r.Text(path)
	if !has {
		return path
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return path + "?" + MarkSecret
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		for _, v := range vals[k] {
			parts = append(parts, r.Text(k)+"="+r.Text(v))
		}
	}
	return path + "?" + strings.Join(parts, "&")
}

// Body redige um corpo. Só JSON e formulário são reconhecidos; o resto não sai (BK-LLM21: falha fechado).
func (r *Redactor) Body(contentType string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch {
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		v, err := jsonstrict.ParseValue(string(body))
		if err != nil {
			return MarkBody
		}
		out := r.jsonValue(v, 0)
		b, err := marshal(out)
		if err != nil || len(b) > 4*MaxValueBytes {
			return MarkBody
		}
		return string(b)
	case ct == "application/x-www-form-urlencoded":
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return MarkBody
		}
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			for _, v := range vals[k] {
				parts = append(parts, r.Text(k)+"="+r.Text(v))
			}
		}
		s := strings.Join(parts, "&")
		if len(s) > 4*MaxValueBytes {
			return MarkBody
		}
		return s
	}
	return MarkBody
}

func (r *Redactor) jsonValue(v any, depth int) any {
	if depth > 8 {
		return MarkLong
	}
	switch x := v.(type) {
	case string:
		return r.Text(x)
	case map[string]any:
		out := map[string]any{}
		n := 0
		for k, val := range x {
			if n++; n > 64 {
				break
			}
			out[r.Text(k)] = r.jsonValue(val, depth+1)
		}
		return out
	case []any:
		var out []any
		for i, val := range x {
			if i >= 32 {
				break
			}
			out = append(out, r.jsonValue(val, depth+1))
		}
		return out
	case int64:
		if s := r.Text(itoa64(x)); s != itoa64(x) {
			return s
		}
		return x
	}
	return v
}
