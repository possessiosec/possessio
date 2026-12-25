// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"strings"
)

// Request é a requisição como o proxy a recebeu: método, alvo cru, cabeçalhos na ordem e com repetições, e o
// corpo em bytes. O guard só lê; o backend recebe estes mesmos bytes (BK-G21).
type Request struct {
	method         string
	target         string
	headers        [][2]string
	body           []byte
	headersOnly    bool
	cut            bool // chegou só uma parte do corpo
	failOnBodyRead bool
}

// NewRequest cria a requisição; o método passa para maiúsculas.
func NewRequest(method, target string) *Request {
	return &Request{method: strings.ToUpper(method), target: target, body: []byte{}}
}

// Header acrescenta um cabeçalho.
func (r *Request) Header(name, value string) *Request {
	r.headers = append(r.headers, [2]string{name, value})
	return r
}

// Body define o corpo.
func (r *Request) Body(b []byte) *Request { r.body = b; return r }

// BodyString define o corpo em UTF-8.
func (r *Request) BodyString(s string) *Request { return r.Body([]byte(s)) }

// HeadersOnly marca o adaptador sem acesso ao corpo (só ext_authz).
func (r *Request) HeadersOnly() *Request { r.headersOnly = true; r.body = []byte{}; return r }

// Method devolve o método.
func (r *Request) Method() string { return r.method }

// Target devolve o alvo cru.
func (r *Request) Target() string { return r.target }

// BodyAvailable é false quando o adaptador não vê o corpo.
func (r *Request) BodyAvailable() bool { return !r.headersOnly }

// RawBody devolve o corpo original.
func (r *Request) RawBody() []byte {
	if r.failOnBodyRead {
		panic("corpo indisponível")
	}
	return r.body
}

// Values devolve todos os valores do cabeçalho, sem diferença de caixa no nome, na ordem.
func (r *Request) Values(name string) []string {
	var out []string
	for _, h := range r.headers {
		if strings.EqualFold(h[0], name) {
			out = append(out, h[1])
		}
	}
	return out
}

type pair struct{ k, v string }

// target é a leitura do alvo cru: recusa o que dois parsers leriam diferente (BK-G20).
type target struct {
	raw, segments []string
	query         []pair
}

func amb(t, p string) *Ambiguous { return &Ambiguous{t, p} }

func parseTarget(t string) (*target, error) {
	if !strings.HasPrefix(t, "/") {
		return nil, amb("not_origin_form", "path")
	}
	for k := 0; k < len(t); k++ {
		c := t[k]
		if c < 0x21 || c > 0x7e {
			return nil, amb("raw_non_ascii", "path")
		}
		if c == '#' {
			return nil, amb("fragment", "path")
		}
		if c == '\\' {
			return nil, amb("backslash", "path")
		}
	}
	path, q, hasQ := strings.Cut(t, "?")
	out := &target{}
	for _, seg := range strings.Split(path[1:], "/") {
		if seg == "." || seg == ".." {
			return nil, amb("dot_segment", "path")
		}
		if strings.IndexByte(seg, ';') >= 0 {
			return nil, amb("semicolon", "path")
		}
		d, err := pctDecode(seg, false, true, "path")
		if err != nil {
			return nil, err
		}
		out.raw = append(out.raw, seg)
		out.segments = append(out.segments, d)
	}
	if hasQ {
		p, err := pairs(q, "query")
		if err != nil {
			return nil, err
		}
		out.query = p
	}
	return out, nil
}

// pairs lê a=1&b=2 com + como espaço; também corpos x-www-form-urlencoded.
func pairs(s, where string) ([]pair, error) {
	var out []pair
	if s == "" {
		return out, nil
	}
	if strings.IndexByte(s, ';') >= 0 {
		return nil, amb("semicolon", where)
	}
	for _, p := range strings.Split(s, "&") {
		if p == "" {
			return nil, amb("empty_parameter", where)
		}
		n, v, _ := strings.Cut(p, "=")
		if n == "" {
			return nil, amb("empty_parameter", where)
		}
		dn, err := pctDecode(n, true, false, where)
		if err != nil {
			return nil, err
		}
		dv, err := pctDecode(v, true, false, where)
		if err != nil {
			return nil, err
		}
		out = append(out, pair{dn, dv})
	}
	return out, nil
}

func parseForm(body []byte) ([]pair, error) {
	for _, b := range body {
		if b < 0x21 || b > 0x7e {
			return nil, amb("raw_non_ascii", "/")
		}
	}
	return pairs(string(body), "/")
}

// pctDecode é o percent-encoding estrito: no caminho recusa qualquer %25, barra e ponto codificados; na query
// recusa %25 seguido de dois hexadecimais (codificação dupla). NUL e controle sempre recusados.
func pctDecode(s string, plusIsSpace, inPath bool, where string) (string, error) {
	out := make([]byte, 0, len(s))
	for k := 0; k < len(s); k++ {
		c := s[k]
		switch {
		case c == '%':
			if k+2 >= len(s) {
				return "", amb("invalid_percent", where)
			}
			h, hok := hexDigit(s[k+1])
			l, lok := hexDigit(s[k+2])
			if !hok || !lok {
				return "", amb("invalid_percent", where)
			}
			b := h*16 + l
			if b == 0x25 {
				hexFollows := k+4 < len(s) && isHexDigit(s[k+3]) && isHexDigit(s[k+4])
				if inPath || hexFollows {
					return "", amb("double_encoding", where)
				}
			}
			if inPath && (b == 0x2f || b == 0x5c) {
				return "", amb("encoded_slash", where)
			}
			if inPath && b == 0x2e {
				return "", amb("encoded_dot", where)
			}
			if b == 0 {
				return "", amb("nul", where)
			}
			if b < 0x20 || b == 0x7f {
				return "", amb("control", where)
			}
			out = append(out, b)
			k += 2
		case c == '+' && plusIsSpace:
			out = append(out, ' ')
		default:
			out = append(out, c)
		}
	}
	d, err := decodeUTF8(out, where)
	if err != nil {
		return "", err
	}
	return d, nil
}

func isHexDigit(c byte) bool { _, ok := hexDigit(c); return ok }
