// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"strings"

	"possessiosec.com/possessio/go/server"
)

type credentialState uint8

const (
	// Zero nunca significa ausência comprovada.
	credentialInvalid credentialState = iota
	credentialAbsent
	credentialSingle
	credentialOther // um valor só, bem formado, de outro esquema (Digest): não é token nem ambiguidade
)

// maxTokenLength é o maior token cujo cnf o gate lê; acima disso a credencial é recusada, não ignorada.
const maxTokenLength = 16_384

type authorizationInput struct {
	state  credentialState
	value  server.Authorization
	reason string
}

func readAuthorization(values []string) authorizationInput {
	switch len(values) {
	case 0:
		return authorizationInput{state: credentialAbsent, reason: "token.MISSING"}
	case 1:
		a, err := server.ParseAuthorization(values[0])
		if err != nil || !schemeName(a.Scheme) {
			return authorizationInput{reason: "token.SCHEME"}
		}
		if len(a.Token) > maxTokenLength {
			// grande demais para ler o cnf: não dá para saber se é vinculado, e isso nunca vale como "não é"
			return authorizationInput{reason: "token.TOO_LARGE"}
		}
		if token68(a.Token) {
			return authorizationInput{state: credentialSingle, value: a}
		}
		// Outro esquema bem formado com parâmetros (Digest, AWS4-HMAC-SHA256) é uma credencial só, da aplicação,
		// e não é ambíguo; ela segue como esquema não aceito. Se um parâmetro esconder um token com cnf, é ambíguo.
		if !strings.EqualFold(a.Scheme, "dpop") && !strings.EqualFold(a.Scheme, "bearer") && authParams(a.Token) {
			return authorizationInput{state: credentialOther, value: a, reason: "token.SCHEME"}
		}
		return authorizationInput{reason: "token.SCHEME"}
	default:
		return authorizationInput{reason: "token.MULTIPLE"}
	}
}

func alnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func schemeName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !alnum(s[i]) && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(s[i])) {
			return false
		}
	}
	return true
}

// token68 confere exatamente um valor opaco; não tenta extrair candidatos nem faz suposições
// sobre o que outra camada pode escolher. Validação criptográfica continua nos verificadores.
func token68(s string) bool {
	raw := strings.TrimRight(s, "=")
	if raw == "" {
		return false
	}
	for i := range len(raw) {
		if !alnum(raw[i]) && !strings.ContainsRune("-._~+/", rune(raw[i])) {
			return false
		}
	}
	return true
}

// proofInput só classifica a forma. A assinatura, o vínculo e o replay são conferidos depois.
func proofInput(values []string) (credentialState, string) {
	if len(values) == 0 {
		return credentialAbsent, ""
	}
	if len(values) > 1 {
		return credentialInvalid, "proof.MULTIPLE"
	}
	if !token68(strings.Trim(values[0], " \t")) {
		return credentialInvalid, "proof.MALFORMED"
	}
	return credentialSingle, ""
}

// authParams confere a lista de parâmetros de RFC 9110 §11.2 (nome=token ou nome="texto", separados por
// vírgula), sem parâmetro repetido e sem nenhum valor que seja um JWT com cnf.
func authParams(s string) bool {
	seen := map[string]bool{}
	rest := strings.TrimSpace(s)
	for rest != "" {
		name, after, ok := strings.Cut(rest, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if !ok || !schemeName(name) || seen[name] {
			return false
		}
		seen[name] = true
		after = strings.TrimLeft(after, " \t")
		var val string
		if strings.HasPrefix(after, `"`) {
			end := 1
			for end < len(after) && after[end] != '"' {
				if after[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(after) {
				return false
			}
			val, rest = after[1:end], after[end+1:]
		} else {
			i := strings.IndexByte(after, ',')
			if i < 0 {
				i = len(after)
			}
			val, rest = strings.TrimSpace(after[:i]), after[i:]
			if val == "" || !schemeName(strings.Trim(val, "=/+")) && !token68(val) {
				return false
			}
		}
		if unverifiedCnf(val) != nil || cnfAmbiguous(val) {
			return false
		}
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			break
		}
		if rest[0] != ',' {
			return false
		}
		rest = strings.TrimLeft(rest[1:], " \t")
		if rest == "" {
			return false
		}
	}
	return len(seen) > 0
}
