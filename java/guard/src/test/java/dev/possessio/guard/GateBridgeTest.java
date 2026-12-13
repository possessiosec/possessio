// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Ponte com o DecisionExtension do gate e lado da resposta (BK-G70, BK-G71). */
class GateBridgeTest {
  final Guard guard = new Guard(new RecordingTelemetry());

  @Test
  void gateRequestWithoutBodyEnforcesHeadersPathAndQueryOnly() {
    GuardRequest r = GateBridge.fromGate("POST", "/orders", Map.of("content-type", List.of("application/json"),
        "content-length", List.of("999")), Optional.empty());
    assertFalse(r.bodyAvailable());
    assertEquals(Decision.Action.ALLOW, guard.evaluate(Policy.of(Fixtures.orders()), r).action());
    GuardRequest bad = GateBridge.fromGate("GET", "/orders/%2e%2e/admin", Map.of(), Optional.empty());
    assertEquals(400, guard.evaluate(Policy.of(Fixtures.orders()), bad).status());
  }

  @Test
  void gateRequestWithBufferedBodyIsValidated() {
    GuardRequest r = GateBridge.fromGate("POST", "/orders", Map.of("content-type", List.of("application/json")),
        Optional.of("{\"x\":1}".getBytes(StandardCharsets.UTF_8)));
    Decision d = guard.evaluate(Policy.of(Fixtures.orders()), r);
    assertEquals("guard.contract_violation", GateBridge.gateReason(d));
    String body = GateBridge.responseBody(d);
    assertTrue(body.contains("\"violation\":\"additional_field\""), body);
    assertFalse(body.contains("\"x\""));
  }

  @Test
  void bridgeOnlyRestricts() {
    Decision allow = guard.evaluate(Policy.of(Fixtures.orders()), Fixtures.postOrder(Fixtures.VALID_ORDER));
    Decision deny = guard.evaluate(Policy.of(Fixtures.orders()), Fixtures.postOrder("{}"));
    assertTrue(GateBridge.forwards(true, allow));
    assertFalse(GateBridge.forwards(false, allow));
    assertFalse(GateBridge.forwards(true, deny));
  }

  @Test
  void responseChecksContentTypeAndSizeAndListsHeaders() { // BK-G70, BK-G71
    String json = Fixtures.text("orders.guard.json").replace("\"latency_budget_ms\": 5,",
        "\"latency_budget_ms\": 5, \"response\": {\"content_type\": \"application/json\", \"max_bytes\": 100, "
            + "\"headers\": {\"Cache-Control\": \"no-store\", \"X-Content-Type-Options\": \"nosniff\"}},");
    ContractSet set = ContractCompiler.compile(json.getBytes(StandardCharsets.UTF_8));
    RecordingTelemetry t = new RecordingTelemetry();
    ResponseCheck rc = new ResponseCheck(t);
    assertEquals(Optional.empty(), rc.check(set, "POST /orders", "application/json; charset=utf-8", 50));
    assertEquals(Optional.of("response_content_type"), rc.check(set, "POST /orders", "text/html", 50));
    assertEquals(Optional.of("response_too_large"), rc.check(set, "POST /orders", "application/json", 101));
    assertEquals(2, t.events().size());
    assertEquals("no-store", set.route("POST /orders").responseHeaders().get("Cache-Control"));
  }
}
