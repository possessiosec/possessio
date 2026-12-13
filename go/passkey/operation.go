// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package passkey

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Field é um campo do corpo que a rota declara como parte da operação.
type Field struct{ Name, Value string }

var errOperation = errors.New("passkey: operação fora do formato")

// OperationHash (BK-W9) é base64url(SHA-256(entrada canônica)), calculado pelo servidor a partir da
// requisição que vai executar, nunca recebido do cliente.
func OperationHash(method, path string, fields []Field) (string, error) {
	in, err := OperationCanonicalInput(method, path, fields)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(in)
	return b64u.EncodeToString(h[:]), nil
}

// OperationCanonicalInput — "possessio-op/1" seguido de "tamanho:bytes" para o método, o caminho e
// cada nome e valor, com os campos ordenados pelos bytes UTF-8 do nome e nome repetido recusado.
func OperationCanonicalInput(method, path string, fields []Field) ([]byte, error) {
	if method == "" {
		return nil, errOperation
	}
	for i := 0; i < len(method); i++ {
		if method[i] < 'A' || method[i] > 'Z' {
			return nil, errOperation
		}
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") || !utf8.ValidString(path) {
		return nil, errOperation
	}
	sorted := append([]Field(nil), fields...)
	for _, f := range sorted {
		if !utf8.ValidString(f.Name) || !utf8.ValidString(f.Value) {
			return nil, errOperation
		}
	}
	// strings em Go comparam byte a byte, que é a ordem dos bytes UTF-8 pedida
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Name == sorted[i-1].Name {
			return nil, errOperation
		}
	}
	var b bytes.Buffer
	b.WriteString("possessio-op/1")
	element := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
	}
	element(method)
	element(path)
	for _, f := range sorted {
		element(f.Name)
		element(f.Value)
	}
	return b.Bytes(), nil
}
