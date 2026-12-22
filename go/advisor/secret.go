// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import "possessiosec.com/possessio/go/telemetry/secretref"

// Segredos da conselheira na instalação com Docker (BK-LLM41): secret:<nome> é o arquivo <nome> do diretório de
// segredos montado só para leitura no contêiner (secretref.Secrets, o mesmo resolvedor da telemetria).

// DefaultSecretsDir é onde o Compose e o docker run montam os segredos.
const DefaultSecretsDir = secretref.DefaultSecretsDir

// Nomes que o advisor.sh grava: a chave da API do provedor e a chave de pseudônimo da instalação.
const (
	SecretAPIKey    = "advisor-api-key"
	SecretPseudonym = "advisor-pseudonym"
)

// CheckRef aceita secret:<nome>, vault:, kms: e, em laboratório, file:.
func CheckRef(ref string, lab bool) error { return secretref.Check(ref, lab) }

// RunSecrets resolve secret:<nome> dentro de Dir.
type RunSecrets = secretref.Secrets
