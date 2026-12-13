// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.util.Locale;

/** Atestação recusada (BK-B19). A mensagem traz só o motivo, nunca a evidência. */
public final class AttestationException extends Exception {
  private static final long serialVersionUID = 1L;

  /** Motivos de recusa, com os códigos da spec. */
  public enum Reason {
    CHALLENGE("challenge"), MALFORMED("malformed"), FORMAT("format"), CHAIN("chain"), NONCE("nonce"),
    RP_ID("rpId"), COUNTER("counter"), ENVIRONMENT("environment"), KEY_ID("keyId"), SECURITY_LEVEL("securityLevel");

    private final String code;

    Reason(String code) { this.code = code; }

    /** Código estável da spec, para métricas e respostas. */
    public String code() { return code; }
  }

  private final Reason reason;

  public AttestationException(Reason reason) {
    super("atestação recusada: " + reason.code().toLowerCase(Locale.ROOT));
    this.reason = reason;
  }

  public Reason reason() { return reason; }
}
