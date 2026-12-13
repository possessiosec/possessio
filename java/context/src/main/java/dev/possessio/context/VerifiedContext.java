// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.context;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Asserção verificada: quem chamou, de que aparelho, em que modo (BK-X10). */
public record VerifiedContext(Map<String, Object> claims) {
  public VerifiedContext {
    claims = Map.copyOf(claims);
  }

  /** {@code sub}, ou {@code null} quando o gate deixou passar em {@code monitor} sem token verificado. */
  public String subject() { return str("sub"); }

  public Optional<String> deviceId() { return Optional.ofNullable(str("device_id")); }

  public Optional<String> jkt() { return Optional.ofNullable(str("jkt")); }

  public Optional<String> x5tS256() { return Optional.ofNullable(str("x5t#S256")); }

  public Optional<String> acr() { return Optional.ofNullable(str("acr")); }

  /** {@code amr}, vazio se ausente. */
  public List<String> amr() {
    Object a = claims.get("amr");
    if (!(a instanceof List<?> l)) return List.of();
    return l.stream().filter(String.class::isInstance).map(String.class::cast).toList();
  }

  /** {@code enforce}, {@code monitor} ou {@code off}. Em {@code monitor} a requisição pode não ter prova. */
  public String mode() { return str("mode"); }

  /**
   * O gate repassou o pedido com todas as checagens aprovadas. Falso quando a asserção traz
   * {@code checks: failed} (pedido repassado em {@code monitor} ou {@code off} com checagem recusada: {@code jkt}
   * e {@code sub} são o que o cliente apresentou) e quando o claim falta (gate anterior a este claim).
   */
  public boolean checksPassed() { return "passed".equals(str("checks")); }

  public String requestId() { return str("rid"); }

  private String str(String k) { return claims.get(k) instanceof String s ? s : null; }
}
