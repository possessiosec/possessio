// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static dev.possessio.updater.Fixtures.window;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.updater.MetricGate.Outcome;
import dev.possessio.updater.MetricWindow.Source;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class MetricGateTest {
  final MetricGate gate = new MetricGate(Thresholds.defaults());

  @Test
  void equalWindowsPass() {
    assertEquals(Outcome.PASS, gate.evaluate(window(1000, 0.001), window(1000, 0.001)).outcome());
  }

  // BK-U31: 5xx acima do limiar reprova.
  @Test
  void fiveHundredsBeyondThresholdFail() {
    MetricGate.Verdict v = gate.evaluate(window(1000, 0.001), window(1000, 0.02));
    assertEquals(Outcome.FAIL, v.outcome());
    assertTrue(v.reasons().get(0).startsWith("5xx"), v.reasons().toString());
  }

  @Test
  void smallDifferenceWithinThresholdPasses() {
    assertEquals(Outcome.PASS, gate.evaluate(window(1000, 0.001), window(1000, 0.004)).outcome());
  }

  @Test
  void refusalByReasonIsGated() {
    MetricWindow blue = window(1000, 0.001);
    MetricWindow green =
        new MetricWindow(Source.GATE, true, 1000, 0.02, 0.001, Map.of("dpop", 0.001, "binding", 0.05), 120, 0.99, Set.of());
    MetricGate.Verdict v = gate.evaluate(blue, green);
    assertEquals(Outcome.FAIL, v.outcome());
    assertTrue(v.reasons().get(0).contains("binding"));
  }

  @Test
  void p99AndEnrollmentAreGated() {
    assertEquals(Outcome.FAIL, gate.evaluate(window(1000, 0.001), window(Source.GATE, true, 1000, 0.001, 400, Set.of())).outcome());
    MetricWindow lowEnroll = new MetricWindow(Source.GATE, true, 1000, 0.02, 0.001, Map.of("dpop", 0.001), 120, 0.90, Set.of());
    assertEquals(Outcome.FAIL, gate.evaluate(window(1000, 0.001), lowEnroll).outcome());
  }

  @Test
  void newErrorClassFails() {
    MetricGate.Verdict v =
        gate.evaluate(window(1000, 0.001), window(Source.GATE, true, 1000, 0.001, 120, Set.of("NullPointerException")));
    assertEquals(Outcome.FAIL, v.outcome());
    assertTrue(v.reasons().get(0).contains("NullPointerException"));
  }

  @Test
  void smallSampleDoesNotDecide() {
    assertEquals(Outcome.INSUFFICIENT, gate.evaluate(window(1000, 0.001), window(3, 0.33)).outcome());
  }

  // BK-U32: métrica só da carga em teste, ou fora do caminho autenticado, não serve.
  @Test
  void workloadOnlyMetricsAreNotAccepted() {
    List<MetricWindow> blue = List.of(window(1000, 0.001));
    List<MetricWindow> green = List.of(window(Source.WORKLOAD, true, 1000, 0.0, 100, Set.of()));
    MetricGate.Verdict v = gate.evaluate(blue, green);
    assertEquals(Outcome.FAIL, v.outcome());
    assertTrue(v.reasons().get(0).contains("BK-U32"));
  }

  @Test
  void unauthenticatedMetricsAreNotAccepted() {
    assertEquals(
        Outcome.FAIL,
        gate.evaluate(window(1000, 0.001), window(Source.PROXY, false, 1000, 0.0, 100, Set.of())).outcome());
  }

  @Test
  void gateIsPreferredOverProxyAndWorkloadIgnored() {
    MetricWindow healthyWorkload = window(Source.WORKLOAD, true, 1000, 0.0, 100, Set.of());
    MetricWindow badGate = window(Source.GATE, true, 1000, 0.05, 120, Set.of());
    MetricWindow okProxy = window(Source.PROXY, true, 1000, 0.001, 120, Set.of());
    assertEquals(badGate, MetricGate.trusted(List.of(healthyWorkload, okProxy, badGate)).orElseThrow());
    assertEquals(
        Outcome.FAIL,
        gate.evaluate(List.of(window(1000, 0.001)), List.of(healthyWorkload, okProxy, badGate)).outcome());
  }
}
