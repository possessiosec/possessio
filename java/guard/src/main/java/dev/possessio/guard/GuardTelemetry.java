// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

/** Destino da telemetria. Falha aqui nunca muda uma decisão (BK-G90). */
public interface GuardTelemetry {
  void event(GuardEvent e);

  /** Latência do guard numa rota ({@code "POST /orders"}), em nanossegundos (BK-G91). */
  default void latency(String route, long nanos) {}
}
