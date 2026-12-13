// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

/** Token vinculado usado sem a prova correspondente. Responda 401 {@code invalid_token}. */
public final class TokenBindingException extends Exception {
  private static final long serialVersionUID = 1L;

  public enum Reason {
    /** Token com {@code cnf.jkt} enviado como Bearer. */
    DOWNGRADE,
    MISSING_PROOF,
    JKT_MISMATCH,
    MISSING_CERTIFICATE,
    CERTIFICATE_MISMATCH
  }

  private final Reason reason;

  public TokenBindingException(Reason reason) {
    super("vínculo do token não confere: " + reason.name().toLowerCase(java.util.Locale.ROOT));
    this.reason = reason;
  }

  public Reason reason() { return reason; }
}
