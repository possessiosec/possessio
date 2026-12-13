// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// XfccElement é um salto do x-forwarded-client-cert. Campos desconhecidos são ignorados.
type XfccElement struct {
	By, Hash, Cert, Chain, Subject *string
	URIs, DNS                      []string
}

var errXfcc = errors.New("XFCC malformado")

// X5t é o x5t#S256 do campo Hash.
func (e XfccElement) X5t() (string, error) {
	if e.Hash == nil {
		return "", errXfcc
	}
	return X5tS256FromHex(*e.Hash)
}

var pemMarkers = regexp.MustCompile(`-----(BEGIN|END) CERTIFICATE-----`)
var spaces = regexp.MustCompile(`\s`)

// CertificateDER é o DER do campo Cert, se presente.
func (e XfccElement) CertificateDER() ([]byte, bool, error) {
	if e.Cert == nil {
		return nil, false, nil
	}
	b := spaces.ReplaceAllString(pemMarkers.ReplaceAllString(*e.Cert, ""), "")
	der, err := base64.StdEncoding.DecodeString(b)
	if err != nil {
		return nil, true, errXfcc
	}
	return der, true, nil
}

// ParseXfcc lê o formato do Envoy: By=...;Hash=...;Cert="...";Subject="...";URI=...;DNS=...
func ParseXfcc(header string) ([]XfccElement, error) {
	raws, err := splitQuoted(header, ',')
	if err != nil {
		return nil, err
	}
	out := make([]XfccElement, 0, len(raws))
	for _, raw := range raws {
		pairs, err := splitQuoted(owsTrim(raw), ';')
		if err != nil {
			return nil, err
		}
		var el XfccElement
		for _, p := range pairs {
			i := strings.IndexByte(p, '=')
			if i <= 0 {
				return nil, errXfcc
			}
			k := strings.ToLower(owsTrim(p[:i]))
			v := unquote(owsTrim(p[i+1:]))
			switch k {
			case "by":
				el.By = &v
			case "hash":
				h := strings.ToLower(v)
				el.Hash = &h
			case "cert":
				d, err := url.QueryUnescape(v)
				if err != nil {
					return nil, errXfcc
				}
				el.Cert = &d
			case "chain":
				d, err := url.QueryUnescape(v)
				if err != nil {
					return nil, errXfcc
				}
				el.Chain = &d
			case "subject":
				el.Subject = &v
			case "uri":
				el.URIs = append(el.URIs, v)
			case "dns":
				el.DNS = append(el.DNS, v)
			}
		}
		out = append(out, el)
	}
	return out, nil
}

func splitQuoted(s string, sep byte) ([]string, error) {
	var out []string
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && quoted && i+1 < len(s) {
			cur.WriteByte(c)
			i++
			cur.WriteByte(s[i])
			continue
		}
		if c == '"' {
			quoted = !quoted
		}
		if c == sep && !quoted {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if quoted {
		return nil, errXfcc
	}
	return append(out, cur.String()), nil
}

func unquote(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		inner := v[1 : len(v)-1]
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
			}
			b.WriteByte(inner[i])
		}
		return b.String()
	}
	return v
}

// Limites do XFCC, conferidos antes de dividir e antes de decodificar (BK-EX14). A folha tem no máximo 4 KiB DER
// (BK-EX10): 5,5 KiB em base64 com marcadores e quebras; o cabeçalho inteiro cabe no max_request_headers_kb do
// Envoy (32 KiB), mesmo com o percent-encoding.
const (
	MaxXfccBytes = 32 * 1024
	MaxCertB64   = 6 * 1024
	MaxChainB64  = 24 * 1024
)

// ErrXfccTooLarge é o erro de XFCC, Cert ou Chain acima do limite.
var ErrXfccTooLarge = errors.New("XFCC acima do limite")

// ParseXfccLimited é o ParseXfcc com o teto de tamanho aplicado antes.
func ParseXfccLimited(header string) ([]XfccElement, error) {
	if len(header) > MaxXfccBytes {
		return nil, ErrXfccTooLarge
	}
	return ParseXfcc(header)
}

// CertificateDERLimited é o CertificateDER com teto no texto (antes do base64) e no DER.
func (e XfccElement) CertificateDERLimited(maxDER int) ([]byte, bool, error) {
	if e.Cert == nil {
		return nil, false, nil
	}
	if len(*e.Cert) > MaxCertB64 {
		return nil, true, ErrXfccTooLarge
	}
	der, has, err := e.CertificateDER()
	if err == nil && len(der) > maxDER {
		return nil, true, ErrXfccTooLarge
	}
	return der, has, err
}

// ChainDERLimited lê o campo Chain (PEM concatenado, folha primeiro, como o Envoy manda) com teto no texto e no
// número de certificados. Devolve os DER na ordem.
func (e XfccElement) ChainDERLimited(maxCerts int) ([][]byte, error) {
	if e.Chain == nil {
		return nil, nil
	}
	if len(*e.Chain) > MaxChainB64 {
		return nil, ErrXfccTooLarge
	}
	var out [][]byte
	rest := []byte(*e.Chain)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, errXfcc
		}
		if len(out) == maxCerts {
			return nil, ErrXfccTooLarge
		}
		out = append(out, b.Bytes)
	}
	if len(strings.TrimSpace(string(rest))) != 0 || len(out) == 0 {
		return nil, errXfcc
	}
	return out, nil
}
