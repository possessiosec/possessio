// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package passkey é o lado servidor do possessio-passkey em Go, só com a biblioteca padrão:
// código preso ao dpop_jkt (BK-W1, BK-W2), escopo de matrícula em aparelho desconhecido (BK-W3),
// desafios de step-up presos à chave e à operação (BK-W4, BK-W9), cadastro de passkey com aviso
// (BK-W5), metadados como sinal de risco (BK-W6), ciclos de vida separados (BK-W7), erros sem
// segredos (BK-W8) e quarentena (BK-W14). Formatos em spec/passkey-and-dbsc.md §2.1, testados
// contra spec/vectors/passkey.json, os mesmos vetores dos SDKs.
//
// A verificação WebAuthn em si (assinatura, origem, rpId, contador) fica com o IdP ou com uma
// biblioteca dedicada, chamada pelo Verifier.
package passkey
