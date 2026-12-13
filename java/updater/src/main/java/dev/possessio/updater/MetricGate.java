// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/** Compara verde com azul na mesma janela e decide se o passo do canário segue (BK-U31, BK-U32). */
public final class MetricGate {
  public enum Outcome {
    PASS,
    FAIL,
    INSUFFICIENT
  }

  public record Verdict(Outcome outcome, List<String> reasons) {
    public Verdict {
      reasons = List.copyOf(reasons);
    }
  }

  private final Thresholds t;

  public MetricGate(Thresholds t) {
    this.t = t;
  }

  /**
   * Escolhe a janela confiável: gate antes de proxy, só pelo caminho autenticado. Métrica só da
   * carga em teste não serve (BK-U32).
   */
  public static Optional<MetricWindow> trusted(List<MetricWindow> samples) {
    return samples.stream()
        .filter(MetricWindow::trusted)
        .min(Comparator.comparing(MetricWindow::source));
  }

  public Verdict evaluate(List<MetricWindow> blueSamples, List<MetricWindow> greenSamples) {
    Optional<MetricWindow> blue = trusted(blueSamples);
    Optional<MetricWindow> green = trusted(greenSamples);
    if (blue.isEmpty() || green.isEmpty())
      return new Verdict(Outcome.FAIL, List.of("métricas sem fonte confiável de gate ou proxy (BK-U32)"));
    return evaluate(blue.get(), green.get());
  }

  public Verdict evaluate(MetricWindow blue, MetricWindow green) {
    if (!blue.trusted() || !green.trusted())
      return new Verdict(Outcome.FAIL, List.of("métricas sem fonte confiável de gate ou proxy (BK-U32)"));
    // Amostra pequena não decide: uma falha em três requisições não é regressão.
    if (green.requests() < t.minRequests() || blue.requests() < t.minRequests())
      return new Verdict(Outcome.INSUFFICIENT, List.of("amostra abaixo de " + t.minRequests() + " requisições"));
    List<String> fail = new ArrayList<>();
    if (green.rate5xx() - blue.rate5xx() > t.max5xxDelta()) fail.add(delta("5xx", blue.rate5xx(), green.rate5xx()));
    if (green.rate4xx() - blue.rate4xx() > t.max4xxDelta()) fail.add(delta("4xx", blue.rate4xx(), green.rate4xx()));
    Set<String> reasons = new HashSet<>(blue.refusalsByReason().keySet());
    reasons.addAll(green.refusalsByReason().keySet());
    for (String r : reasons.stream().sorted().toList()) {
      double b = blue.refusalsByReason().getOrDefault(r, 0.0);
      double g = green.refusalsByReason().getOrDefault(r, 0.0);
      if (g - b > t.maxRefusalDelta()) fail.add(delta("recusa " + r, b, g));
    }
    if (blue.p99Millis() > 0 && green.p99Millis() > blue.p99Millis() * t.maxP99Ratio())
      fail.add(String.format(Locale.ROOT, "p99 %.1f ms contra %.1f ms", green.p99Millis(), blue.p99Millis()));
    if (blue.enrollmentSuccess() - green.enrollmentSuccess() > t.maxEnrollmentDrop())
      fail.add(delta("sucesso de matrícula", blue.enrollmentSuccess(), green.enrollmentSuccess()));
    Set<String> fresh = new HashSet<>(green.errorClasses());
    fresh.removeAll(blue.errorClasses());
    for (String e : fresh.stream().sorted().toList()) fail.add("classe de erro nova: " + e);
    if (!fail.isEmpty()) return new Verdict(Outcome.FAIL, fail);
    return new Verdict(Outcome.PASS, List.of());
  }

  private static String delta(String what, double blue, double green) {
    return String.format(Locale.ROOT, "%s %.4f no verde contra %.4f no azul", what, green, blue);
  }
}
