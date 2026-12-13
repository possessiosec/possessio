// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package lenientjson lê JSON do jeito tolerante de um backend comum: escapes desfeitos, chaves repetidas
// aceitas. Não serve para decidir que algo é válido. Serve só para o gate descobrir que um backend leria
// alguma coisa que a leitura estrita (go/jsonstrict) recusou, e então recusar o pedido por não saber.
// Fica fora dos diretórios de leitura estrita de propósito, e só usa Token/Delim.
package lenientjson

import (
	"bytes"
	"encoding/json"
)

// MaxDepth é o aninhamento máximo percorrido; acima disso a leitura falha (ok=false).
const MaxDepth = 64

// TopLevelKeys devolve as chaves do objeto de cima, na ordem e com repetições, com os escapes desfeitos.
// ok=false quando o texto não é um objeto JSON completo que um leitor tolerante aceitaria: quem chama
// precisa tratar isso como "não sei", nunca como "não tem a chave".
func TopLevelKeys(raw []byte) (keys []string, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, false
		}
		ks, isStr := k.(string)
		if !isStr {
			return nil, false
		}
		keys = append(keys, ks)
		if !skipValue(dec) {
			return nil, false
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	return keys, true
}

// skipValue consome um valor inteiro (escalar, objeto ou lista) só com Token.
func skipValue(dec *json.Decoder) bool {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return false
		}
		if d, isDelim := t.(json.Delim); isDelim {
			switch d {
			case '{', '[':
				depth++
				if depth > MaxDepth {
					return false
				}
			case '}', ']':
				depth--
			}
		}
		if depth == 0 {
			return true
		}
	}
}
