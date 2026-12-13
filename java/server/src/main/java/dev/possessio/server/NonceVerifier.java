// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

/** Confere um {@code nonce} recebido no proof. */
@FunctionalInterface
public interface NonceVerifier {
  boolean isValid(String nonce);
}
