// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"errors"
	"strconv"
	"strings"
)

var errHTU = errors.New("htu inválido")

// uriChar: caracteres aceitos fora de escapes (RFC 2396 + "other" não ASCII).
func uriChar(c byte) bool {
	if c >= 0x80 {
		return true // bytes de caractere não ASCII; UTF-8 já validado pelo chamador ou irrelevante
	}
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	return strings.IndexByte("-_.!~*'();/?:@&=+$,[]", c) >= 0
}

// NormalizeHTU normaliza o htu: minúsculas, porta padrão omitida, caminho intacto, "/" se vazio, sem
// query e fragmento. Recusa o que o RFC 2396 não permite (caracteres fora do RFC 2396, escape inválido).
func NormalizeHTU(url string) (string, error) {
	// esquema
	colon := strings.IndexByte(url, ':')
	if colon <= 0 {
		return "", errHTU
	}
	scheme := url[:colon]
	for i := 0; i < len(scheme); i++ {
		c := scheme[i]
		alpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		if !(alpha || (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))) {
			return "", errHTU
		}
	}
	rest := url[colon+1:]
	hashes := 0
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c == '%':
			if i+2 >= len(rest) || hexVal(rest[i+1]) < 0 || hexVal(rest[i+2]) < 0 {
				return "", errHTU
			}
			i += 2
		case c == '#':
			hashes++
			if hashes > 1 {
				return "", errHTU
			}
		case !uriChar(c):
			return "", errHTU
		}
	}
	if !strings.HasPrefix(rest, "//") {
		return "", errHTU
	}
	rest = rest[2:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	if authority == "" {
		return "", errHTU
	}
	path := rest[end:]
	if q := strings.IndexAny(path, "?#"); q >= 0 {
		path = path[:q]
	}
	return HTUFrom(scheme, authority, path)
}

func hexVal(h byte) int {
	switch {
	case h >= '0' && h <= '9':
		return int(h - '0')
	case h >= 'a' && h <= 'f':
		return int(h-'a') + 10
	case h >= 'A' && h <= 'F':
		return int(h-'A') + 10
	}
	return -1
}

// HTUFrom monta o htu público: esquema e host[:porta] confiáveis da borda, caminho como recebido.
func HTUFrom(scheme, hostPort, rawPath string) (string, error) {
	s := strings.ToLower(scheme)
	if s != "https" && s != "http" {
		return "", errHTU
	}
	if strings.Contains(hostPort, "@") {
		return "", errHTU
	}
	host, port, ok := splitHostPort(hostPort)
	if !ok {
		return "", errHTU
	}
	host = strings.ToLower(host)
	if strings.HasSuffix(host, ".") {
		return "", errHTU // BK-P5
	}
	portOut := ""
	if port != "" {
		if len(port) > 1 && port[0] == '0' {
			return "", errHTU // BK-P5: forma canônica apenas
		}
		p, _ := strconv.Atoi(port)
		if p < 1 || p > 65535 {
			return "", errHTU
		}
		def := 80
		if s == "https" {
			def = 443
		}
		if p != def {
			portOut = ":" + port
		}
	}
	path := rawPath
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	if f := strings.IndexByte(path, '#'); f >= 0 {
		path = path[:f]
	}
	if path == "" {
		path = "/"
	}
	return s + "://" + host + portOut + path, nil
}

// splitHostPort: ^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?$
func splitHostPort(hp string) (host, port string, ok bool) {
	i := 0
	if strings.HasPrefix(hp, "[") {
		j := strings.IndexByte(hp, ']')
		if j < 2 {
			return "", "", false
		}
		for k := 1; k < j; k++ {
			c := hp[k]
			if !(hexVal(c) >= 0 || c == ':' || c == '.') {
				return "", "", false
			}
		}
		i = j + 1
	} else {
		for i < len(hp) {
			c := hp[i]
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
				i++
				continue
			}
			break
		}
		if i == 0 {
			return "", "", false
		}
	}
	host = hp[:i]
	if i == len(hp) {
		return host, "", true
	}
	if hp[i] != ':' {
		return "", "", false
	}
	port = hp[i+1:]
	if len(port) < 1 || len(port) > 5 {
		return "", "", false
	}
	for k := 0; k < len(port); k++ {
		if port[k] < '0' || port[k] > '9' {
			return "", "", false
		}
	}
	return host, port, true
}
