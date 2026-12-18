// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/base64"
	"errors"
	"strings"
)

// Cabeçalhos da RFC 9440 (S-0062, BK-OS01..OS06): o certificado do cliente que a borda confiável viu no TLS, como
// Byte Sequence da RFC 8941 (":base64-do-DER:"), e a cadeia como lista de Byte Sequences, da intermediária mais
// próxima da folha para cima, sem a folha. Padrão aberto, escrito por mais de um fornecedor (Cloudflare desde 2026,
// adaptadores próprios); o XFCC do Envoy fica como adaptador opcional.
const (
	ClientCertHeader      = "client-cert"
	ClientCertChainHeader = "client-cert-chain"
)

var errClientCert = errors.New("Client-Cert malformado")

// ErrClientCertChainAlone é a cadeia sem a folha: a RFC 9440 proíbe (seção 2.3), e o gate recusa.
var ErrClientCertChainAlone = errors.New("Client-Cert-Chain sem Client-Cert")

// isB64 diz se o byte é do alfabeto base64 padrão (RFC 4648 seção 4), o único que a RFC 8941 aceita.
func isB64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// sfBinary lê um Byte Sequence sem parâmetros, com no máximo maxText bytes de texto. Leitura estrita: base64
// padrão com preenchimento, nada de espaço dentro, nada de parâmetro (a RFC 9440 não define nenhum; o que não está
// definido é recusado, nunca ignorado).
func sfBinary(s string, maxText int) ([]byte, error) {
	if len(s) > maxText+2 {
		return nil, ErrXfccTooLarge
	}
	if len(s) < 3 || s[0] != ':' || s[len(s)-1] != ':' {
		return nil, errClientCert
	}
	body := s[1 : len(s)-1]
	for i := 0; i < len(body); i++ {
		if !isB64(body[i]) {
			return nil, errClientCert
		}
	}
	der, err := base64.StdEncoding.Strict().DecodeString(body)
	if err != nil || len(der) == 0 {
		return nil, errClientCert
	}
	return der, nil
}

// trimOWS tira os espaços opcionais (SP e HTAB) das pontas, como a RFC 9110 manda para o valor do campo.
func trimOWS(s string) string { return strings.Trim(s, " \t") }

// ParseClientCert lê as linhas do campo Client-Cert: exatamente uma, com um Byte Sequence. Devolve o DER da folha,
// sem conferir tamanho em DER (quem confere é a política de certificado, BK-EX10..EX16).
func ParseClientCert(lines []string) ([]byte, error) {
	if len(lines) != 1 {
		return nil, errClientCert
	}
	v := trimOWS(lines[0])
	if strings.Contains(v, ",") {
		return nil, errClientCert // duas folhas numa linha
	}
	return sfBinary(v, MaxCertB64)
}

// ParseClientCertChain lê as linhas do campo Client-Cert-Chain como uma lista só (linhas repetidas se juntam com
// vírgula, RFC 9110 seção 5.3). maxCerts limita o número de membros antes de decodificar; MaxChainB64 limita o texto.
// Sem linha, devolve nil.
func ParseClientCertChain(lines []string, maxCerts int) ([][]byte, error) {
	if len(lines) == 0 {
		return nil, nil
	}
	total := 0
	for _, l := range lines {
		total += len(l)
	}
	if total > MaxChainB64 {
		return nil, ErrXfccTooLarge
	}
	var out [][]byte
	for _, l := range lines {
		for _, m := range strings.Split(l, ",") {
			m = trimOWS(m)
			if m == "" {
				return nil, errClientCert
			}
			if len(out) == maxCerts {
				return nil, ErrXfccTooLarge
			}
			der, err := sfBinary(m, MaxCertB64)
			if err != nil {
				return nil, err
			}
			out = append(out, der)
		}
	}
	return out, nil
}

// FormatClientCert escreve o DER como valor do Client-Cert (o que um adaptador manda ao gate).
func FormatClientCert(der []byte) string { return ":" + base64.StdEncoding.EncodeToString(der) + ":" }
