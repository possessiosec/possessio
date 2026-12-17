// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pcontext

import (
	"crypto/subtle"
	"strings"

	"possessiosec.com/possessio/go/server"
)

// CheckBinding confere que o Possessio-Context fala deste pedido, não só deste método e caminho (BK-RY10,
// BK-RY11): hq tem que ser o hash da query crua que chegou, e bh o hash do corpo que chegou. bodyComplete diz se
// body é o corpo inteiro; corpo que não coube no limite nunca casa. Asserção sem bh ou sem hq é recusada: o gate
// omite bh quando não viu o corpo inteiro, e um gate anterior a esses claims não prende nenhum dos dois.
// Motivos: HQ e BH.
func CheckBinding(claims map[string]any, rawQuery string, body []byte, bodyComplete bool) error {
	hq, ok := claims["hq"].(string)
	if !ok || !same(hq, server.BindingDigest([]byte(rawQuery))) {
		return fail("HQ")
	}
	bh, ok := claims["bh"].(string)
	if !ok || !bodyComplete || !same(bh, server.BindingDigest(body)) {
		return fail("BH")
	}
	return nil
}

// identityClaims liga cada cabeçalho simples que o gate pode escrever (BK-X14) à claim que o sustenta.
var identityClaims = map[string]string{
	"x-possessio-user": "sub", "x-possessio-device": "device_id", "x-possessio-mode": "mode", "x-possessio-checks": "checks",
}

// CheckIdentity confere os cabeçalhos de identidade que acompanham a marca: cada um só vale se vier uma vez, em uma
// grafia só, e igual à claim. Sem isto, quem controla a borda usa a marca válida da própria conta com o usuário de
// outra pessoa no cabeçalho, e a aplicação que lê o cabeçalho acredita (BK-RY15).
func CheckIdentity(claims map[string]any, headers map[string][]string) error {
	seen := map[string]bool{}
	for k, vs := range headers {
		name := strings.ToLower(strings.ReplaceAll(k, "_", "-"))
		claim, ok := identityClaims[name]
		if !ok || len(vs) == 0 {
			continue
		}
		want, ok := claims[claim].(string)
		if !ok || len(vs) != 1 || seen[name] || !same(vs[0], want) {
			return fail("IDENTITY")
		}
		seen[name] = true
	}
	return nil
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
