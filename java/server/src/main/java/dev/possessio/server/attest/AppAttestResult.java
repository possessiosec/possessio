// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.security.interfaces.ECPublicKey;

/**
 * App Attest aceito. Guarde {@code keyId} e {@code publicKey} para conferir asserções depois;
 * o recibo vai sem verificação para quem quiser consultar a Apple (BK-B16).
 */
public record AppAttestResult(String keyId, ECPublicKey publicKey, Environment environment, byte[] receipt) {
  /** Ambiente indicado pelo {@code aaguid}. */
  public enum Environment { PRODUCTION, DEVELOPMENT }

  public AppAttestResult {
    receipt = receipt.clone();
  }

  @Override public byte[] receipt() { return receipt.clone(); }
}
