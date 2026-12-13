// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

/**
 * Resultado de um passo do contrato.
 *
 * @param ok aceito ou recusado
 * @param value quando aceito: o jkt (validador), o resultado do vínculo (BEARER, DPOP...) ou o deviceId
 * @param reason quando recusado: o nome do motivo (ex.: JTI, DOWNGRADE, REVOKED)
 */
public record Outcome(boolean ok, String value, String reason) {
  public static Outcome accepted(String value) { return new Outcome(true, value, null); }

  public static Outcome rejected(String reason) { return new Outcome(false, null, reason); }
}
