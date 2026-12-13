// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.util.Objects;

/**
 * Recusa do certificado do aparelho com motivo estável ({@code cert.TOO_LARGE}, {@code cert.CHAIN_TOO_LARGE},
 * {@code cert.CHAIN_TOO_DEEP}, {@code cert.ALGORITHM}, {@code cert.UNKNOWN_CRITICAL_EXTENSION},
 * {@code cert.TOO_MANY_SANS}, {@code cert.TOO_MANY_EXTENSIONS}, {@code cert.UNTRUSTED}, {@code cert.MALFORMED}),
 * os mesmos do gate (BK-EX10..EX16).
 */
public final class ClientCertificateException extends RuntimeException {
  private static final long serialVersionUID = 1L;
  private final String reason;

  public ClientCertificateException(String reason) {
    super(reason, null, false, false);
    this.reason = Objects.requireNonNull(reason);
  }

  public String reason() { return reason; }
}
