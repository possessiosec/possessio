// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.assertion;

import java.security.interfaces.ECPublicKey;

/**
 * Chave P-256 que assina o {@code Possessio-Context} (BK-X12). Em produção, implemente sobre o KMS ou HSM
 * (a parte privada nunca sai de lá); {@link LocalAssertionKey} é só para laboratório e testes.
 */
public interface AssertionKey {
  String kid();

  ECPublicKey publicKey();

  /** Assinatura ES256 de {@code input}, em R||S (64 bytes). */
  byte[] sign(byte[] input);
}
