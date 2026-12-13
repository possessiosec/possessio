// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Telemetria em memória: guarda eventos e latências e calcula percentis (testes, laboratório, {@code doctor}). */
public final class RecordingTelemetry implements GuardTelemetry {
  private final List<GuardEvent> events = Collections.synchronizedList(new ArrayList<>());
  private final Map<String, List<Long>> latencies = new ConcurrentHashMap<>();

  @Override public void event(GuardEvent e) { events.add(e); }

  @Override public void latency(String route, long nanos) {
    latencies.computeIfAbsent(route, k -> Collections.synchronizedList(new ArrayList<>())).add(nanos);
  }

  public List<GuardEvent> events() { synchronized (events) { return List.copyOf(events); } }

  /** Percentil {@code p} (0..100) das latências da rota, ou 0 sem amostras. */
  public long percentileNanos(String route, int p) {
    List<Long> l = latencies.get(route);
    if (l == null || l.isEmpty()) return 0;
    List<Long> s;
    synchronized (l) { s = new ArrayList<>(l); }
    Collections.sort(s);
    int idx = (int) Math.ceil(p / 100.0 * s.size()) - 1;
    return s.get(Math.max(0, Math.min(s.size() - 1, idx)));
  }

  public String dump() { return events().toString(); }
}
