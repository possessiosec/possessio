// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

/** Opções de avaliação que não vêm do contrato. */
public final class GuardOptions {
  private final Long latencyBudgetOverrideNanos;
  final boolean patchesOnly;

  private GuardOptions(Long override, boolean patchesOnly) {
    this.latencyBudgetOverrideNanos = override;
    this.patchesOnly = patchesOnly;
  }

  public static GuardOptions defaults() { return new GuardOptions(null, false); }

  /** Orçamento de latência único para todas as rotas, em vez do {@code latency_budget_ms} de cada uma. */
  public GuardOptions withLatencyBudgetOverrideNanos(long nanos) { return new GuardOptions(nanos, patchesOnly); }

  /** Só os patches valem (release antiga ainda não confirmada como fora, BK-G51); o contrato não recusa. */
  GuardOptions patchesOnly() { return new GuardOptions(latencyBudgetOverrideNanos, true); }

  Long latencyBudgetFor(RouteContract r) {
    if (latencyBudgetOverrideNanos != null) return latencyBudgetOverrideNanos;
    return r == null ? null : r.latencyBudgetNanos;
  }
}
