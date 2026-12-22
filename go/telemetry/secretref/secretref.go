// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package secretref guarda segredos só por referência (BK-T62, BK-T82, BK-H41): secret:<nome> (arquivo do diretório
// de segredos do contêiner), vault:<caminho>#<campo>, kms:<id> e, no perfil de laboratório, file:<caminho absoluto>.
// Material secreto em linha é recusado.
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
	// nome fechado: sem barra, sem ponto, então não há como sair do diretório de segredos
	secretRe = regexp.MustCompile(`^secret:[a-z0-9][a-z0-9-]{0,63}$`)
	inline   = []*regexp.Regexp{regexp.MustCompile(`-----BEGIN`), regexp.MustCompile(`PRIVATE KEY`),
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
	case strings.HasPrefix(ref, "secret:"):
		if secretRe.MatchString(ref) {
			return nil
		}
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

// Mux escolhe o resolvedor pelo esquema (secret, vault, kms, file). Os de vault e kms vêm do deploy.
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

// DefaultSecretsDir é onde o Compose e o docker run montam os segredos do contêiner.
const DefaultSecretsDir = "/run/secrets"

const maxSecret = 64 << 10

var errSecret = errors.New("secretref: secret missing, empty, larger than 64 KiB or readable by group or others")

// Secrets resolve secret:<nome> como o arquivo <nome> de Dir (vazio: DefaultSecretsDir), a convenção do Compose que
// o gate e o coletor já usam (BK-T82, BK-LLM41). Vale fora do laboratório: o nome é fechado e o caminho não vem da
// referência. Recusa link para fora do diretório, arquivo legível por grupo ou outros, vazio ou acima de 64 KiB; o
// erro nunca traz o valor.
type Secrets struct{ Dir string }

// Resolve lê o segredo.
func (s Secrets) Resolve(ref string) ([]byte, error) {
	if !secretRe.MatchString(ref) {
		return nil, ErrNotRef
	}
	dir := s.Dir
	if dir == "" {
		dir = DefaultSecretsDir
	}
	f, err := os.OpenInRoot(dir, strings.TrimPrefix(ref, "secret:"))
	if err != nil {
		return nil, errSecret
	}
	defer func() { _ = f.Close() }() // só leitura
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, errSecret
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSecret+1))
	if err != nil || len(b) > maxSecret || len(strings.TrimSpace(string(b))) == 0 {
		return nil, errSecret
	}
	return b, nil
}
