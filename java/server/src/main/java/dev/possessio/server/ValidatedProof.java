// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

/** Resultado de um proof aceito. Registre {@code jkt}; nunca registre o proof nem o token. */
public record ValidatedProof(String jkt, String jti, long issuedAt, String nonce) {}
