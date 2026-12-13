// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

/** O aparelho do cadastro não confere com a requisição. Responda 401 ou 403 e não repasse. */
public final class DeviceBindingException extends Exception {
  private static final long serialVersionUID = 1L;

  /** Motivos da recusa. */
  public enum Reason {
    /** Nenhum aparelho no cadastro para esta requisição. */
    UNKNOWN_DEVICE,
    /** Aparelho revogado. */
    REVOKED,
    /** Aparelho de outro usuário. */
    USER_MISMATCH,
    /** Sem proof DPoP, ou com chave que não está registrada para o aparelho. */
    KEY_NOT_REGISTERED,
    /** Certificado apresentado diferente do registrado, ou certificado num aparelho sem mTLS. */
    CERTIFICATE_MISMATCH
  }

  private final Reason reason;

  public DeviceBindingException(Reason reason) {
    super("aparelho não confere: " + reason.name().toLowerCase(java.util.Locale.ROOT));
    this.reason = reason;
  }

  public Reason reason() { return reason; }
}
