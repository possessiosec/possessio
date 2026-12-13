// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.OptionalInt;

/**
 * Freio humano de um ambiente (BK-U33). O padrão é {@link #none()}: produção inclusive, tudo
 * automático desde o primeiro ciclo. Com freio, a promoção espera aprovação antes de entrar no
 * passo {@code approvalAtPercent}; com {@code liftAfterCycles}, o freio sai sozinho depois desse
 * número de ciclos seguidos sem incidente.
 */
public record Brake(OptionalInt approvalAtPercent, OptionalInt liftAfterCycles) {
  public Brake {
    approvalAtPercent.ifPresent(
        p -> {
          if (p < 1 || p > 100) throw new IllegalArgumentException("passo do freio fora de 1..100 %");
        });
    liftAfterCycles.ifPresent(
        n -> {
          if (n < 1) throw new IllegalArgumentException("liftAfterCycles abaixo de 1");
        });
    if (approvalAtPercent.isEmpty() && liftAfterCycles.isPresent())
      throw new IllegalArgumentException("liftAfterCycles sem passo de aprovação");
  }

  public static Brake none() {
    return new Brake(OptionalInt.empty(), OptionalInt.empty());
  }

  public static Brake at(int percent) {
    return new Brake(OptionalInt.of(percent), OptionalInt.empty());
  }

  public static Brake at(int percent, int liftAfterCycles) {
    return new Brake(OptionalInt.of(percent), OptionalInt.of(liftAfterCycles));
  }

  /** Se entrar no passo {@code percent} exige aprovação, dado o histórico de ciclos limpos. */
  public boolean needsApproval(int percent, int incidentFreeCycles) {
    if (approvalAtPercent.isEmpty() || approvalAtPercent.getAsInt() != percent) return false;
    return liftAfterCycles.isEmpty() || incidentFreeCycles < liftAfterCycles.getAsInt();
  }
}
