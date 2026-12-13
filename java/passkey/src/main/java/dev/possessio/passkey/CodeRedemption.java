// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

/**
 * BK-W1, BK-W2: o código emitido depois do login com passkey só é resgatado com proof DPoP da
 * chave cujo thumbprint veio no {@code dpop_jkt} do pedido de autorização.
 *
 * <p>Chame no endpoint de token depois de validar o proof ({@code DPoPProofValidator} do
 * possessio-server), com o {@code dpop_jkt} guardado junto com o código.
 */
public final class CodeRedemption {
  private CodeRedemption() {}

  /**
   * @param requestedDpopJkt {@code dpop_jkt} do pedido de autorização, guardado com o código
   * @param proofJkt {@code jkt} do proof DPoP validado no resgate, ou {@code null} sem proof
   */
  public static void check(String requestedDpopJkt, String proofJkt) throws PasskeyException {
    if (!Text.isThumbprint(requestedDpopJkt)) throw new PasskeyException(PasskeyException.Reason.NOT_BOUND);
    if (proofJkt == null) throw new PasskeyException(PasskeyException.Reason.PROOF_REQUIRED);
    if (!Text.constantTimeEquals(requestedDpopJkt, proofJkt)) throw new PasskeyException(PasskeyException.Reason.KEY_MISMATCH);
  }
}
