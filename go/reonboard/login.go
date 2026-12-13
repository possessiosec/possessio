// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"mime"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Formatos do corpo do login legado.
const (
	FormatForm = "form"
	FormatJSON = "json"
)

// MaxLoginLen é o tamanho máximo do identificador de login, em bytes.
const MaxLoginLen = 256

// ErrAmbiguousLogin cobre campo ausente, repetido, em duas codificações ou fora das regras (BK-O42).
var ErrAmbiguousLogin = errors.New("reonboard: identificador de login ausente ou ambíguo")

// LoginField declara onde está o identificador de login e como canonicalizá-lo (BK-O42).
type LoginField struct {
	Name   string
	Format string // form (padrão) ou json
	Fold   bool   // caixa baixa
	Trim   bool   // tira espaço nas pontas
}

// Extract lê o identificador do corpo e o devolve canônico. query é a query string crua da requisição:
// o campo também na URL é ambíguo.
func (f LoginField) Extract(contentType string, body []byte, query string) (string, error) {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", ErrAmbiguousLogin
	}
	if query != "" {
		if n, ok := countForm(query, f.Name); !ok || n > 0 {
			return "", ErrAmbiguousLogin
		}
	}
	var raw string
	switch {
	case (f.Format == "" || f.Format == FormatForm) && mt == "application/x-www-form-urlencoded":
		n, ok := countForm(string(body), f.Name)
		if !ok || n != 1 {
			return "", ErrAmbiguousLogin
		}
		raw, _ = formValue(string(body), f.Name)
	case f.Format == FormatJSON && mt == "application/json":
		obj, err := jsonstrict.ParseObject(string(body))
		if err != nil {
			return "", ErrAmbiguousLogin
		}
		s, ok := obj[f.Name].(string)
		if !ok {
			return "", ErrAmbiguousLogin
		}
		raw = s
	default:
		return "", ErrAmbiguousLogin
	}
	return f.canonical(raw)
}

// countForm conta quantos pares decodificam para o nome; ok=false se algum par não decodifica.
func countForm(s, name string) (int, bool) {
	n := 0
	for _, pair := range strings.Split(s, "&") {
		if pair == "" {
			continue
		}
		k, _, _ := strings.Cut(pair, "=")
		dk, err := url.QueryUnescape(k)
		if err != nil || !utf8.ValidString(dk) {
			return 0, false
		}
		if dk == name {
			n++
		}
	}
	return n, true
}

func formValue(s, name string) (string, bool) {
	for _, pair := range strings.Split(s, "&") {
		k, v, _ := strings.Cut(pair, "=")
		if dk, _ := url.QueryUnescape(k); dk == name {
			dv, err := url.QueryUnescape(v)
			return dv, err == nil
		}
	}
	return "", false
}

// canonical aplica as regras declaradas. Recusa UTF-8 inválido, controle, formatação (largura zero),
// marcas combinantes (a mesma letra em duas formas Unicode) e letras fora do ASCII cuja caixa vira ASCII
// (o sinal Kelvin vira `k`): o gate e a aplicação poderiam ler contas diferentes.
func (f LoginField) canonical(v string) (string, error) {
	if !utf8.ValidString(v) {
		return "", ErrAmbiguousLogin
	}
	if f.Trim {
		v = strings.TrimSpace(v)
	}
	if v == "" || len(v) > MaxLoginLen {
		return "", ErrAmbiguousLogin
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Mn, unicode.Mc, unicode.Me) || r == utf8.RuneError {
			return "", ErrAmbiguousLogin
		}
		if r >= utf8.RuneSelf && (unicode.ToLower(r) < utf8.RuneSelf || unicode.ToUpper(r) < utf8.RuneSelf) {
			return "", ErrAmbiguousLogin
		}
	}
	if f.Fold {
		v = strings.ToLower(v)
	}
	return v, nil
}

// Pseudonym é o pseudônimo da conta: HMAC-SHA-256 do identificador canônico com a chave da implantação
// (BK-O81). Nem o gate nem o cadastro guardam o identificador.
func Pseudonym(key []byte, canonical string) string {
	return "acct:" + keyedDigest(key, "possessio-acct/1\x00", canonical)
}

// keyedDigest é o HMAC-SHA-256 de domain||msg com a chave da implantação, em base64url sem padding.
func keyedDigest(key []byte, domain, msg string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domain + msg))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// HashID é o hash de um identificador opaco (id de credencial, cookie da aplicação) para guardar.
func HashID(kind string, b []byte) string {
	h := sha256.New()
	h.Write([]byte("possessio-" + kind + "/1\x00"))
	h.Write(b)
	return kind + ":" + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// TruncateSource corta o endereço de origem em /24 (IPv4) ou /48 (IPv6) (BK-O81).
func TruncateSource(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}
