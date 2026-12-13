// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package secretref guarda segredos só por referência (BK-T62, BK-H41): vault:<caminho>#<campo>, kms:<id> e, no
// perfil de laboratório, file:<caminho absoluto>. Material secreto em linha é recusado.
package secretref

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	vaultRe = regexp.MustCompile(`^vault:[A-Za-z0-9_][A-Za-z0-9_./-]{0,255}#[A-Za-z0-9_.-]{1,64}$`)
	kmsRe   = regexp.MustCompile(`^kms:[A-Za-z0-9_][A-Za-z0-9_./:@-]{0,511}$`)
	inline  = []*regexp.Regexp{regexp.MustCompile(`-----BEGIN`), regexp.MustCompile(`PRIVATE KEY`),
		regexp.MustCompile(`"d"\s*:`), regexp.MustCompile(`^MII[A-Za-z0-9+/]{20,}`)}
)

// ErrNotRef é devolvido para qualquer valor que não é referência válida; nunca traz o valor.
var ErrNotRef = errors.New("secretref: not a secret reference")

// LooksInline diz se o texto parece material secreto em linha.
func LooksInline(s string) bool {
	for _, re := range inline {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// Check aceita só referências; file: só quando lab é verdadeiro e com caminho absoluto limpo.
func Check(ref string, lab bool) error {
	if LooksInline(ref) {
		return ErrNotRef
	}
	switch {
	case strings.HasPrefix(ref, "vault:"):
		if vaultRe.MatchString(ref) && !strings.Contains(ref, "..") {
			return nil
		}
	case strings.HasPrefix(ref, "kms:"):
		if kmsRe.MatchString(ref) && !strings.Contains(ref, "..") {
			return nil
		}
	case strings.HasPrefix(ref, "file:"):
		p := strings.TrimPrefix(ref, "file:")
		if lab && filepath.IsAbs(p) && filepath.Clean(p) == p && len(p) < 1024 {
			return nil
		}
	}
	return ErrNotRef
}

// Resolver lê o segredo de uma referência.
type Resolver interface {
	Resolve(ref string) ([]byte, error)
}

// Mux escolhe o resolvedor pelo esquema (vault, kms, file). Os de vault e kms vêm do deploy.
type Mux map[string]Resolver

// Resolve resolve pelo esquema.
func (m Mux) Resolve(ref string) ([]byte, error) {
	i := strings.IndexByte(ref, ':')
	if i <= 0 {
		return nil, ErrNotRef
	}
	r, ok := m[ref[:i]]
	if !ok {
		return nil, errors.New("secretref: no resolver for scheme " + ref[:i])
	}
	return r.Resolve(ref)
}

// Files resolve file:<caminho> (laboratório).
type Files struct{}

// Resolve lê o arquivo, no máximo 1 MiB.
func (Files) Resolve(ref string) ([]byte, error) {
	if !strings.HasPrefix(ref, "file:") {
		return nil, ErrNotRef
	}
	f, err := os.Open(strings.TrimPrefix(ref, "file:"))
	if err != nil {
		return nil, errors.New("secretref: cannot read file reference")
	}
	defer func() { _ = f.Close() }() // só leitura
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return nil, errors.New("secretref: cannot read file reference")
	}
	if len(b) > 1<<20 {
		return nil, errors.New("secretref: file reference larger than 1 MiB")
	}
	return b, nil
}
