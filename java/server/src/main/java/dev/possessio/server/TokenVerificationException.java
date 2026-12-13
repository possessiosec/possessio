// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

/** Access token recusado. Responda 401 {@code invalid_token}. */
public final class TokenVerificationException extends Exception {
  private static final long serialVersionUID = 1L;

  /** Motivos da recusa. */
  public enum Reason {
    /** JWT malformado. */
    MALFORMED,
    /** Algoritmo fora da lista (só RS256 e ES256). */
    ALG,
    /** Nenhuma chave do JWKS com esse kid, mesmo depois da nova busca. */
    UNKNOWN_KEY,
    /** Assinatura não confere. */
    SIGNATURE,
    /** exp no passado (com tolerância). */
    EXPIRED,
    /** nbf no futuro (com tolerância). */
    NOT_YET_VALID,
    /** iss diferente do esperado. */
    ISSUER,
    /** aud não contém o esperado. */
    AUDIENCE
  }

  private final Reason reason;

  public TokenVerificationException(Reason reason) {
    super("access token recusado: " + reason.name().toLowerCase(java.util.Locale.ROOT));
    this.reason = reason;
  }

  public Reason reason() { return reason; }
}
