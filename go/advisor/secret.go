// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"errors"
	"io"
	"os"
	"regexp"
	"strings"

	"possessiosec.com/possessio/go/telemetry/secretref"
)

// Segredos da conselheira na instalação com Docker (BK-LLM41): secret:<nome> é o arquivo <nome> do diretório de
// segredos montado só para leitura no contêiner (/run/secrets, a convenção do Compose que o gate e o coletor já
// usam). O nome é fechado (sem barra, sem ponto), o arquivo não pode ser lido por grupo nem por outros e tem no
// máximo 64 KiB. O valor nunca aparece em erro.

// DefaultSecretsDir é onde o Compose e o docker run montam os segredos.
const DefaultSecretsDir = "/run/secrets"

// Nomes que o advisor.sh grava: a chave da API do provedor e a chave de pseudônimo da instalação.
const (
	SecretAPIKey    = "advisor-api-key"
	SecretPseudonym = "advisor-pseudonym"
)

var secretName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// CheckRef aceita secret:<nome> ou qualquer referência que o secretref aceita (vault:, kms:, file: em laboratório).
func CheckRef(ref string, lab bool) error {
	if name, ok := strings.CutPrefix(ref, "secret:"); ok {
		if secretName.MatchString(name) {
			return nil
		}
		return secretref.ErrNotRef
	}
	return secretref.Check(ref, lab)
}

// RunSecrets resolve secret:<nome> dentro de Dir.
type RunSecrets struct{ Dir string }

var errSecret = errors.New("advisor: segredo ilegível ou com permissão aberta demais")

// Resolve lê o segredo; recusa nome fora do padrão, link para fora, permissão de grupo ou de outros e mais de 64 KiB.
func (s RunSecrets) Resolve(ref string) ([]byte, error) {
	name, ok := strings.CutPrefix(ref, "secret:")
	if !ok || !secretName.MatchString(name) {
		return nil, secretref.ErrNotRef
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return nil, errSecret
	}
	defer func() { _ = root.Close() }() // só leitura
	f, err := root.Open(name)
	if err != nil {
		return nil, errSecret
	}
	defer func() { _ = f.Close() }() // só leitura
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, errSecret
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil || len(b) > 64<<10 || len(strings.TrimSpace(string(b))) == 0 {
		return nil, errSecret
	}
	return b, nil
}
