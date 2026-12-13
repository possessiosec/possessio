// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pcontext

import (
	"crypto/subtle"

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

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
