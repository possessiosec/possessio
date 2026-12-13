// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package botauth confere agentes de IA e robôs que assinam cada pedido com HTTP Message Signatures (RFC 9421)
// no perfil Web Bot Auth do IETF (draft-ietf-webbotauth-httpsig-protocol): Signature-Input com tag
// "web-bot-auth", Signature e Signature-Agent com o endereço do dono do agente.
//
// A conferência nunca busca chave na rede: as chaves vêm de um arquivo de diretório que o operador grava (o
// comando possessio-agents fetch busca e confere o diretório de cada agente permitido). Assim o gate não vira
// ponte para endereços internos (SSRF). A chave é achada pelo par (endereço do dono, impressão da chave), a
// assinatura precisa cobrir a autoridade e o Signature-Agent, created tem no máximo 5 minutos e a mesma
// assinatura só vale uma vez. Resultado Verified identifica o agente; nunca libera nada sozinho (S-0058).
package botauth
