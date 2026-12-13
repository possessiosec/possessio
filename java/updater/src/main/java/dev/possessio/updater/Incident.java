// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/** Incidente aberto por um rollback: candidato, passo, métrica que falhou e evidência (BK-U43). */
public record Incident(
    Instant at, String environment, Version candidate, String phase, String reason, List<String> evidence) {
  public Incident {
    Objects.requireNonNull(at, "at");
    Objects.requireNonNull(candidate, "candidate");
    Objects.requireNonNull(phase, "phase");
    Objects.requireNonNull(reason, "reason");
    evidence = List.copyOf(evidence);
  }
}
