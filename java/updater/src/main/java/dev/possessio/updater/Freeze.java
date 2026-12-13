// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Instant;
import java.util.Objects;

/** Janela de congelamento do calendário, como fechamento de mês (BK-U34). Fim exclusivo. */
public record Freeze(Instant start, Instant end, String reason) {
  /** O que acontece com um ciclo em andamento quando o congelamento começa. */
  public enum InProgress {
    ROLLBACK,
    HOLD
  }

  public Freeze {
    Objects.requireNonNull(start, "start");
    Objects.requireNonNull(end, "end");
    Objects.requireNonNull(reason, "reason");
    if (!end.isAfter(start)) throw new IllegalArgumentException("congelamento termina antes de começar");
  }

  public boolean covers(Instant t) {
    return !t.isBefore(start) && t.isBefore(end);
  }
}
