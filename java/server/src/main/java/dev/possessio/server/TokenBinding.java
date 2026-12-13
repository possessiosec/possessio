// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.util.Locale;
import java.util.Map;

/**
 * Confere o {@code cnf} do access token contra o que a requisição provou, com a regra
 * anti-downgrade: token com {@code cnf.jkt} nunca passa como Bearer, e token com
 * {@code cnf.x5t#S256} nunca passa sem o certificado correspondente.
 */
public final class TokenBinding {
  private TokenBinding() {}

  public enum Result { BEARER, DPOP, MTLS, DPOP_AND_MTLS }

  /** Cabeçalho Authorization separado em esquema e token. */
  public record Authorization(String scheme, String token) {}

  public static Authorization parseAuthorization(String header) {
    String h = header == null ? "" : Ows.trim(header);
    int sp = h.indexOf(' ');
    if (sp <= 0) throw new IllegalArgumentException("Authorization sem esquema e token");
    String token = Ows.trim(h.substring(sp + 1));
    if (token.isEmpty()) throw new IllegalArgumentException("Authorization sem token");
    return new Authorization(h.substring(0, sp), token);
  }

  /**
   * @param cnf claim {@code cnf} do token (ou da introspecção), ou {@code null}
   * @param scheme esquema do Authorization ("DPoP" ou "Bearer")
   * @param proofJkt {@code jkt} do proof DPoP validado, ou {@code null}
   * @param presentedX5t {@code x5t#S256} do certificado do handshake (ex.: via XFCC), ou {@code null}
   */
  public static Result check(Map<String, Object> cnf, String scheme, String proofJkt, String presentedX5t)
      throws TokenBindingException {
    Object jkt = cnf == null ? null : cnf.get("jkt");
    Object x5t = cnf == null ? null : cnf.get("x5t#S256");
    if (jkt != null) {
      if (scheme == null || !scheme.toLowerCase(Locale.ROOT).equals("dpop")) throw new TokenBindingException(TokenBindingException.Reason.DOWNGRADE);
      if (proofJkt == null) throw new TokenBindingException(TokenBindingException.Reason.MISSING_PROOF);
      if (!DPoPProofValidator.constantTimeEquals(String.valueOf(jkt), proofJkt)) throw new TokenBindingException(TokenBindingException.Reason.JKT_MISMATCH);
    }
    if (x5t != null) {
      if (presentedX5t == null) throw new TokenBindingException(TokenBindingException.Reason.MISSING_CERTIFICATE);
      if (!DPoPProofValidator.constantTimeEquals(String.valueOf(x5t), presentedX5t)) throw new TokenBindingException(TokenBindingException.Reason.CERTIFICATE_MISMATCH);
    }
    if (jkt != null && x5t != null) return Result.DPOP_AND_MTLS;
    if (jkt != null) return Result.DPOP;
    if (x5t != null) return Result.MTLS;
    return Result.BEARER;
  }
}
