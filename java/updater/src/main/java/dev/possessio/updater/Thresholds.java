// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

/**
 * Diferença máxima tolerada entre verde e azul na mesma janela (BK-U31). Taxas em fração (0,005 =
 * 0,5 ponto percentual); {@code maxP99Ratio} é multiplicador sobre o p99 do azul.
 */
public record Thresholds(
    double max4xxDelta,
    double max5xxDelta,
    double maxRefusalDelta,
    double maxP99Ratio,
    double maxEnrollmentDrop,
    long minRequests) {
  public Thresholds {
    if (max4xxDelta < 0 || max5xxDelta < 0 || maxRefusalDelta < 0 || maxEnrollmentDrop < 0)
      throw new IllegalArgumentException("limiar negativo");
    if (maxP99Ratio < 1) throw new IllegalArgumentException("maxP99Ratio abaixo de 1");
    if (minRequests < 1) throw new IllegalArgumentException("minRequests abaixo de 1");
  }

  public static Thresholds defaults() {
    return new Thresholds(0.01, 0.005, 0.005, 1.25, 0.02, 200);
  }
}
