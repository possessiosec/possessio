// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.context;

/** {@code Possessio-Context} recusado. O backend responde 401 e não atende a requisição. */
public final class ContextVerificationException extends Exception {
  private static final long serialVersionUID = 1L;

  /** Motivos, na ordem em que são checados. Mesmos nomes do contrato ({@code kind: context}). */
  public enum Reason {
    MISSING, MULTIPLE, MALFORMED, TYP, ALG, UNKNOWN_KEY, SIGNATURE, ISSUER, AUDIENCE, LIFETIME, EXPIRED,
    NOT_YET_VALID, HTM, HTU, JTI
  }

  private final Reason reason;

  public ContextVerificationException(Reason reason) {
    super("Possessio-Context recusado: " + reason.name().toLowerCase(java.util.Locale.ROOT));
    this.reason = reason;
  }

  public Reason reason() { return reason; }
}
