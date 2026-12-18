// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Redactor removes secrets and replaces personal data with pseudonyms before
// anything goes into a support package (BK-SUP04..SUP07). Secrets (tokens,
// keys, passwords, cookies, private keys) are dropped, never pseudonymised:
// whoever reads the package must not be able to use or test them. Personal
// data (e-mail, CPF, CNPJ, public IP addresses, device and key thumbprints,
// account subjects) becomes a pseudonym made with a key drawn for this
// package only, so the same value reads the same inside one package (an AI
// can follow one client through the logs) and cannot be linked across
// packages or reversed by a dictionary. Private, loopback and link-local
// addresses stay as they are: they name the protected servers, which is what
// support needs to see.
type Redactor struct {
	key    []byte
	mu     sync.Mutex
	counts map[string]int
}

// NewRedactor uses key (32 random bytes, kept only in memory) for the pseudonyms.
func NewRedactor(key []byte) *Redactor {
	return &Redactor{key: append([]byte(nil), key...), counts: map[string]int{}}
}

// Counts returns how many values of each kind were removed or replaced.
func (r *Redactor) Counts() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]int, len(r.counts))
	for k, v := range r.counts {
		out[k] = v
	}
	return out
}

func (r *Redactor) count(kind string) {
	r.mu.Lock()
	r.counts[kind]++
	r.mu.Unlock()
}

// pseudo returns kind-xxxxxxxxxx, stable for (kind, value) inside one package.
func (r *Redactor) pseudo(kind, v string) string {
	r.count(kind)
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(v))
	return kind + "-" + hex.EncodeToString(m.Sum(nil)[:5])
}

func (r *Redactor) secret(kind string) string {
	r.count(kind)
	return "[REMOVIDO:" + kind + "]"
}

// Names of fields whose value is a secret: dropped whatever it looks like.
var secretKey = regexp.MustCompile(`(?i)(pass(word|wd|phrase)?|senha|secret|segredo|token|api[_-]?key|apikey|private[_-]?key|privkey|client[_-]?secret|` +
	`authorization|proxy[_-]?authorization|cookie|set[_-]?cookie|session[_-]?id|credential|credencial|dpop|signature|assinatura|(^|[_.-])otp($|[_.-])|(^|[_.-])pin$|seed|semente|` +
	`(^|[_.-])key$|^key[_-]?(file|data|pem|material)?$|access[_-]?key|bearer)`)

// Fields that are not secrets but carry them in practice and are never
// needed by support: the value is dropped.
var dropKey = regexp.MustCompile(`(?i)^(body|request[_-]?body|response[_-]?body|payload|query|querystring|raw)$`)

// Names of fields whose value identifies a person or a device: pseudonymised.
var personKey = regexp.MustCompile(`(?i)^(e-?mail|cpf|cnpj|document|documento|phone|telefone|celular|mobile|user(name)?|usuario|login|sub|sub_hash|subject|` +
	`device_id|deviceid|jkt|x5t(#s256)?|cnf|thumbprint|operator|actor|nome|full_?name|account|conta|ip|client_ip|remote_ip|remote_addr|peer|xff|x-forwarded-for)$`)

// Fields that must survive as they are: they carry no personal data and the
// redaction of text would ruin them (hash chain, rule ids, routes).
var keepKey = regexp.MustCompile(`(?i)^(ts|at|time|timestamp|@timestamp|level|severity|event|type|decision|mode|route|method|htm|status|code|reason|rule|rules|` +
	`rid|request_id|component|config|caller|version|seq|n|count|kind|source)$`)

var (
	rePEM      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reJWT      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)
	reAuthHdr  = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|dpop|cookie|set-cookie|x-api-key|x-auth-token)(["']?\s*[:=]\s*["']?)([^"'\r\n]+)`)
	reScheme   = regexp.MustCompile(`(?i)\b(bearer|basic|dpop|digest|negotiate)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reKV       = regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:pass(?:word|wd)?|senha|secret|segredo|token|api[_-]?key|apikey|private[_-]?key|client[_-]?secret|session[_-]?id|credential|access[_-]?key)[A-Za-z0-9_.-]*)(["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&,;"'}]+)`)
	reURLCreds = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`)
	reEmail    = regexp.MustCompile(`\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b`)
	reCPF      = regexp.MustCompile(`\b\d{3}\.\d{3}\.\d{3}-\d{2}\b`)
	reCNPJ     = regexp.MustCompile(`\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b`)
	reDigits   = regexp.MustCompile(`\b\d{11,19}\b`)
	reIPv4     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIPv6     = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}`)
	reOpaque   = regexp.MustCompile(`[A-Za-z0-9_+/-]{32,}={0,2}`)
	reUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// Text redacts one line of free text.
func (r *Redactor) Text(s string) string {
	if s == "" {
		return s
	}
	s = rePEM.ReplaceAllStringFunc(s, func(string) string { return r.secret("pem") })
	s = reJWT.ReplaceAllStringFunc(s, func(string) string { return r.secret("jwt") })
	s = reAuthHdr.ReplaceAllStringFunc(s, func(m string) string {
		p := reAuthHdr.FindStringSubmatch(m)
		return p[1] + p[2] + r.secret("cabecalho")
	})
	s = reScheme.ReplaceAllStringFunc(s, func(m string) string {
		return strings.Fields(m)[0] + " " + r.secret("credencial")
	})
	s = reURLCreds.ReplaceAllStringFunc(s, func(m string) string {
		return reURLCreds.FindStringSubmatch(m)[1] + r.secret("credencial") + "@"
	})
	s = reKV.ReplaceAllStringFunc(s, func(m string) string {
		p := reKV.FindStringSubmatch(m)
		return p[1] + p[2] + r.secret("segredo")
	})
	s = reEmail.ReplaceAllStringFunc(s, func(m string) string { return r.pseudo("email", strings.ToLower(m)) })
	s = reCNPJ.ReplaceAllStringFunc(s, func(m string) string { return r.pseudo("cnpj", onlyDigits(m)) })
	s = reCPF.ReplaceAllStringFunc(s, func(m string) string { return r.pseudo("cpf", onlyDigits(m)) })
	s = reDigits.ReplaceAllStringFunc(s, func(m string) string {
		switch {
		case len(m) == 11 && cpfValid(m):
			return r.pseudo("cpf", m)
		case len(m) == 14 && cnpjValid(m):
			return r.pseudo("cnpj", m)
		case len(m) >= 13 && luhn(m):
			return r.secret("cartao")
		}
		return m
	})
	s = reIPv4.ReplaceAllStringFunc(s, r.ip)
	s = reIPv6.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Count(m, ":") < 2 {
			return m
		}
		return r.ip(m)
	})
	s = reOpaque.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, "[REMOVIDO") || reUUID.MatchString(m) || strings.Count(m, "/") > 1 || isWordy(m) {
			return m
		}
		return r.pseudo("id", m)
	})
	return s
}

// ip pseudonymises a public address and keeps private ones.
func (r *Redactor) ip(m string) string {
	a, err := netip.ParseAddr(m)
	if err != nil {
		return m
	}
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
		return m
	}
	if a.Is4() || a.Is4In6() {
		return r.pseudo("ip4", a.Unmap().String())
	}
	return r.pseudo("ip6", a.String())
}

// isWordy: a long run that is plainly words or a path piece (snake_case
// names, dotted Go symbols) rather than an opaque value.
func isWordy(m string) bool {
	if strings.ContainsAny(m, "+/=") {
		return false
	}
	digits, upper := 0, 0
	for _, c := range m {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			upper++
		}
	}
	return digits == 0 && upper < len(m)/4 && strings.ContainsAny(m, "_-")
}

// Line redacts one log line: a JSON object field by field (also behind the
// timestamp container output puts in front), anything else as text.
func (r *Redactor) Line(s string) string {
	if g := leadRFC3339.FindStringIndex(s); g != nil && strings.HasPrefix(strings.TrimSpace(s[g[1]:]), "{") {
		return s[:g[1]] + r.Line(s[g[1]:])
	}
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
		var v map[string]any
		d := json.NewDecoder(strings.NewReader(t))
		d.UseNumber()
		if d.Decode(&v) == nil {
			b, err := json.Marshal(r.Value("", v))
			if err == nil {
				return string(b)
			}
		}
	}
	return r.Text(s)
}

// JSON redacts a JSON document; what does not parse is redacted as text.
func (r *Redactor) JSON(b []byte) []byte {
	var v any
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return []byte(r.Text(string(b)))
	}
	out, err := json.MarshalIndent(r.Value("", v), "", "  ")
	if err != nil {
		return []byte(r.Text(string(b)))
	}
	return append(out, '\n')
}

// Value redacts a decoded JSON value found under the member key.
func (r *Redactor) Value(key string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out[k] = r.Value(k, x[k])
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = r.Value(key, e)
		}
		return out
	case string:
		return r.str(key, x)
	case json.Number, bool, nil:
		if key != "" && secretKey.MatchString(key) && !keepKey.MatchString(key) && x != nil {
			if _, isBool := x.(bool); !isBool {
				return r.secret("segredo")
			}
		}
		if n, ok := x.(json.Number); ok && personKey.MatchString(key) {
			return r.pseudo("pessoa", n.String())
		}
		return x
	}
	return v
}

func (r *Redactor) str(key, s string) string {
	switch {
	case key == "" || s == "":
		return r.Text(s)
	case keepKey.MatchString(key):
		if key == "reason" || key == "route" || key == "rules" || key == "config" {
			return r.Text(s)
		}
		return s
	case dropKey.MatchString(key):
		return r.secret("conteudo")
	case secretKey.MatchString(key):
		return r.secret("segredo")
	case personKey.MatchString(key):
		if a, err := netip.ParseAddr(s); err == nil {
			return r.ip(a.String())
		}
		return r.pseudo("pessoa", s)
	}
	return r.Text(s)
}

var envLine = regexp.MustCompile(`^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$`)

// Env redacts a KEY=VALUE file (apps.env, ban.env): values of secret-looking
// keys are dropped, the rest goes through Text.
func (r *Redactor) Env(b []byte) []byte {
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			lines[i] = r.Text(l)
			continue
		}
		p := envLine.FindStringSubmatch(l)
		if p == nil {
			lines[i] = r.Text(l)
			continue
		}
		name := strings.ToLower(p[2])
		if secretKey.MatchString(name) || strings.HasSuffix(name, "_key") || strings.Contains(name, "secret") {
			// a public site key is still dropped: support never needs it and some providers' keys are not public
			lines[i] = p[1] + p[2] + p[3] + r.secret("segredo")
			continue
		}
		lines[i] = p[1] + p[2] + p[3] + r.Text(p[4])
	}
	return []byte(strings.Join(lines, "\n"))
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func cpfValid(d string) bool {
	if len(d) != 11 || strings.Count(d, d[:1]) == 11 {
		return false
	}
	for _, n := range []int{9, 10} {
		sum := 0
		for i := 0; i < n; i++ {
			sum += int(d[i]-'0') * (n + 1 - i)
		}
		v := sum * 10 % 11
		if v == 10 {
			v = 0
		}
		if v != int(d[n]-'0') {
			return false
		}
	}
	return true
}

func cnpjValid(d string) bool {
	if len(d) != 14 || strings.Count(d, d[:1]) == 14 {
		return false
	}
	w1 := []int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	w2 := []int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	check := func(w []int) int {
		sum := 0
		for i, x := range w {
			sum += int(d[i]-'0') * x
		}
		if v := sum % 11; v >= 2 {
			return 11 - v
		}
		return 0
	}
	return check(w1) == int(d[12]-'0') && check(w2) == int(d[13]-'0')
}

func luhn(d string) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}
