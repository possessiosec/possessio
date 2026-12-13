// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Duration;
import java.util.List;
import java.util.Objects;

/** Passos do canário com tempo mínimo em cada um (BK-U30). */
public record CanaryPlan(List<Step> steps) {
  public record Step(int percent, Duration minDuration) {
    public Step {
      Objects.requireNonNull(minDuration, "minDuration");
      if (percent < 1 || percent > 100) throw new IllegalArgumentException("passo fora de 1..100 %");
      if (minDuration.isNegative() || minDuration.isZero())
        throw new IllegalArgumentException("passo sem tempo mínimo");
    }
  }

  public CanaryPlan {
    steps = List.copyOf(steps);
    if (steps.isEmpty()) throw new IllegalArgumentException("plano sem passos");
    for (int i = 1; i < steps.size(); i++)
      if (steps.get(i).percent() <= steps.get(i - 1).percent())
        throw new IllegalArgumentException("passos precisam subir");
    if (steps.get(steps.size() - 1).percent() != 100)
      throw new IllegalArgumentException("o último passo é 100 %");
    if (steps.size() < 2) throw new IllegalArgumentException("canário precisa de passo abaixo de 100 %");
  }

  /** 1, 5, 25, 50 e 100 %; 30 min até 5 %, 2 h de 25 % em diante. */
  public static CanaryPlan defaults() {
    Duration shortStep = Duration.ofMinutes(30);
    Duration longStep = Duration.ofHours(2);
    return new CanaryPlan(
        List.of(
            new Step(1, shortStep),
            new Step(5, shortStep),
            new Step(25, longStep),
            new Step(50, longStep),
            new Step(100, longStep)));
  }
}
