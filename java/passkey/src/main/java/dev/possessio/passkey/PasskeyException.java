// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

/**
 * Recusa de uma regra do possessio-passkey. A mensagem é só o código do motivo: nunca leva
 * asserção, desafio, código de autorização nem thumbprint (BK-W8).
 */
public final class PasskeyException extends Exception {
  private static final long serialVersionUID = 1L;

  /** Motivos da recusa. */
  public enum Reason {
    /** O pedido de autorização não trouxe {@code dpop_jkt} válido (BK-W1). */
    NOT_BOUND,
    /** O resgate do código chegou sem proof DPoP (BK-W2). */
    PROOF_REQUIRED,
    /** O proof do resgate é de outra chave (BK-W2). */
    KEY_MISMATCH,
    /** Cadastro de passkey numa sessão sem aparelho cadastrado (BK-W5). */
    DEVICE_NOT_REGISTERED,
    /** Cadastro de passkey sem step-up aceito (BK-W5). */
    STEP_UP_REQUIRED,
  }

  private final Reason reason;

  public PasskeyException(Reason reason) {
    super(reason.name());
    this.reason = reason;
  }

  public Reason reason() { return reason; }
}
