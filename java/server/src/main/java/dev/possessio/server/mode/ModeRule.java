// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.mode;

/**
 * Regra do modo, aplicada depois de todas as checagens (BK-X2, BK-X3, BK-X5). Igual ao
 * {@code decide} de {@code formal/PossessioFormal/Suite/Gate.lean}:
 *
 * <ul>
 *   <li>vinculado sem prova: recusa em qualquer modo;
 *   <li>{@code enforce}: dependência fora do ar, indisponível; prova ok, passa; senão, recusa;
 *   <li>{@code monitor}: dependência fora do ar com vínculo, indisponível; senão, passa;
 *   <li>{@code off}: passa.
 * </ul>
 *
 * O modo nunca vem do cliente: não há parâmetro para isso.
 */
public final class ModeRule {
  private ModeRule() {}

  public enum Verdict { ALLOW, DENY, UNAVAILABLE }

  /**
   * @param bound token com {@code cnf}, aparelho ou sessão já vinculados (ou vínculo que não se pôde descartar)
   * @param proofOk todas as provas exigidas conferem
   * @param depsUp cache, cadastro, JWKS e relógio responderam
   */
  public static Verdict decide(Mode mode, boolean bound, boolean proofOk, boolean depsUp) {
    if (bound && !proofOk) return Verdict.DENY;
    return switch (mode) {
      case ENFORCE -> !depsUp ? Verdict.UNAVAILABLE : proofOk ? Verdict.ALLOW : Verdict.DENY;
      case MONITOR -> !depsUp && bound ? Verdict.UNAVAILABLE : Verdict.ALLOW;
      case OFF -> Verdict.ALLOW;
    };
  }
}
