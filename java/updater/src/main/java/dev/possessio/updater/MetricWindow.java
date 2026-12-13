// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Métricas de uma pilha numa janela. {@code source} e {@code authenticated} dizem de onde vieram:
 * o portão só aceita gate ou proxy pelo caminho de telemetria autenticado (BK-U32).
 */
public record MetricWindow(
    Source source,
    boolean authenticated,
    long requests,
    double rate4xx,
    double rate5xx,
    Map<String, Double> refusalsByReason,
    double p99Millis,
    double enrollmentSuccess,
    Set<String> errorClasses) {
  public enum Source {
    GATE,
    PROXY,
    WORKLOAD
  }

  public MetricWindow {
    Objects.requireNonNull(source, "source");
    refusalsByReason = Map.copyOf(refusalsByReason);
    errorClasses = Set.copyOf(errorClasses);
    if (requests < 0) throw new IllegalArgumentException("requests negativo");
  }

  public boolean trusted() {
    return authenticated && source != Source.WORKLOAD;
  }
}
