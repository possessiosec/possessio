// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

/** Proof recusado. A mensagem traz só o motivo, nunca o proof. */
public final class DPoPValidationException extends Exception {
  private static final long serialVersionUID = 1L;

  /** Motivos, na ordem das checagens. Use em métricas de recusa. */
  public enum Reason { MISSING, MULTIPLE, MALFORMED, TYP, ALG, JWK, SIGNATURE, HTM, HTU, IAT, NONCE, JTI, ATH, JKT_MISMATCH }

  private final Reason reason;
  private final String algs;

  public DPoPValidationException(Reason reason) { this(reason, DPoPProofValidator.DEFAULT_ALGS); }

  /** Recusa com a lista de algoritmos que o validador aceita, para o desafio (S-0064). */
  public DPoPValidationException(Reason reason, java.util.List<String> algs) {
    super("proof DPoP recusado: " + reason.name().toLowerCase(java.util.Locale.ROOT));
    this.reason = reason;
    this.algs = String.join(" ", algs);
  }

  public Reason reason() { return reason; }

  /** Responder com {@code DPoP-Nonce} novo e {@code use_dpop_nonce}. */
  public boolean useDPoPNonce() { return reason == Reason.NONCE; }

  /** Código de erro OAuth (RFC 9449 §7.1 e §8). */
  public String errorCode() {
    if (reason == Reason.NONCE) return "use_dpop_nonce";
    if (reason == Reason.MISSING) return "invalid_token";
    return "invalid_dpop_proof";
  }

  /** Valor de {@code WWW-Authenticate} para o servidor de recurso (status 401). */
  public String wwwAuthenticate() { return "DPoP error=\"" + errorCode() + "\", algs=\"" + algs + "\""; }

  /** Corpo JSON para o token endpoint (status 400). */
  public String tokenEndpointBody() { return "{\"error\":\"" + errorCode() + "\"}"; }
}
