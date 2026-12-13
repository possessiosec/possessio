// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static dev.possessio.guard.Fixtures.VALID_ORDER;
import static dev.possessio.guard.Fixtures.postOrder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** GT-18, GT-19, GT-21: falha fechada, telemetria sem valores e latência medida (BK-G90..G92). */
class FailClosedTest {
  @Test
  void guardWithoutPolicyAnswers503() { // GT-19, BK-G90
    GuardService s = new GuardService(new RecordingTelemetry());
    Decision d = s.evaluate(postOrder(VALID_ORDER));
    assertEquals(503, d.status());
    assertEquals("guard_unavailable", d.reason());
    assertEquals(Decision.Action.DENY, d.action());
  }

  @Test
  void internalFailureOnEnforceRouteAnswers503() { // GT-19
    GuardService s = new GuardService(new RecordingTelemetry());
    s.install(Policy.of(Fixtures.orders()));
    GuardRequest broken = GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json")
        .body(VALID_ORDER).failOnBodyRead().build();
    assertEquals(503, s.evaluate(broken).status());
  }

  @Test
  void telemetryFailureNeverChangesTheDecision() { // BK-G90
    Guard g = new Guard(new GuardTelemetry() {
      @Override public void event(GuardEvent e) { throw new IllegalStateException("sink down"); }
      @Override public void latency(String route, long nanos) { throw new IllegalStateException("sink down"); }
    });
    assertEquals(Decision.Action.ALLOW, g.evaluate(Policy.of(Fixtures.orders()), postOrder(VALID_ORDER)).action());
    assertEquals(400, g.evaluate(Policy.of(Fixtures.orders()), postOrder("{\"x\":1}")).status());
  }

  @Test
  void logsAndDecisionsCarryNoRawValues() { // GT-18, BK-G92
    RecordingTelemetry t = new RecordingTelemetry();
    Guard g = new Guard(t);
    Set<String> secrets = new HashSet<>();
    String[] bodies = {
      "{\"sku\":\"ZZ-SECRET-1\",\"quantity\":2}",
      "{\"sku\":\"ABC-1234\",\"quantity\":77777}",
      "{\"sku\":\"ABC-1234\",\"quantity\":2,\"buyer_cpf\":\"39053344705X\"}",
      "{\"sku\":\"ABC-1234\",\"quantity\":2,\"tags\":[\"SECRET-TAG\"]}",
      "{\"sku\":\"ABC-1234\",\"quantity\":2,\"SECRET-KEY\":\"SECRET-VAL\"}",
      "{\"sku\":\"ABC-1234\",\"quantity\":2,\"note\":\"SECRET-NOTE" + "x".repeat(200) + "\"}",
    };
    secrets.add("ZZ-SECRET-1"); secrets.add("77777"); secrets.add("39053344705X"); secrets.add("SECRET-TAG");
    secrets.add("SECRET-KEY"); secrets.add("SECRET-VAL"); secrets.add("SECRET-NOTE");
    StringBuilder all = new StringBuilder();
    for (String b : bodies) {
      all.append(g.evaluate(Policy.of(Fixtures.orders()), postOrder(b)));
      all.append(g.evaluate(Policy.of(Fixtures.orders("monitor")), postOrder(b)));
    }
    all.append(g.evaluate(Policy.of(Fixtures.orders()), GuardRequest.builder("GET", "/orders/SECRET-ID").build()));
    all.append(g.evaluate(Policy.of(Fixtures.orders()),
        GuardRequest.builder("GET", "/orders/0f8fad5b-d9cb-469f-a165-70867728950e?SECRET-Q=SECRET-QV").build()));
    secrets.add("SECRET-ID"); secrets.add("SECRET-Q"); secrets.add("SECRET-QV");
    all.append(t.dump());
    for (String s : secrets) assertFalse(all.toString().contains(s), s);
  }

  @Test
  void latencyIsMeasuredPerRouteAndBudgetOverrunsAlarmWithoutSkipping() { // GT-21, BK-G91
    RecordingTelemetry t = new RecordingTelemetry();
    Guard g = new Guard(t);
    Policy p = Policy.of(Fixtures.orders());
    for (int i = 0; i < 500; i++) g.evaluate(p, postOrder(VALID_ORDER));
    long p50 = t.percentileNanos("POST /orders", 50), p99 = t.percentileNanos("POST /orders", 99);
    assertTrue(p50 > 0 && p99 >= p50);
    String slow = "{\"sku\":\"ABC-1234\",\"quantity\":2,\"note\":\"" + "a".repeat(140) + "\"}";
    Policy zero = Policy.of(Fixtures.orders(), GuardOptions.defaults().withLatencyBudgetOverrideNanos(0));
    Decision d = g.evaluate(zero, postOrder(slow.replace("\"quantity\":2", "\"quantity\":0")));
    assertEquals(400, d.status());
    assertTrue(t.events().stream().anyMatch(e -> e.kind().equals("latency_budget_exceeded")));
  }
}
