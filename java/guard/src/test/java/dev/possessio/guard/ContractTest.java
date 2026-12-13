// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static dev.possessio.guard.Fixtures.VALID_ORDER;
import static dev.possessio.guard.Fixtures.postOrder;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Contratos positivos por rota: GT-01, GT-02, GT-03, GT-05, GT-06 (BK-G10..G14, BK-G21, BK-G22). */
class ContractTest {
  final RecordingTelemetry telemetry = new RecordingTelemetry();
  final Guard guard = new Guard(telemetry);

  Decision run(ContractSet set, GuardRequest r) { return guard.evaluate(Policy.of(set), r); }

  @Test
  void validRequestIsAllowedAndForwardedByteIdentical() { // GT-05, BK-G21
    GuardRequest r = postOrder(VALID_ORDER);
    byte[] before = r.body().clone();
    Decision d = run(Fixtures.orders(), r);
    assertEquals(Decision.Action.ALLOW, d.action(), d.toString());
    assertSame(r.body(), d.forwardBody(r));
    assertSame(r.target(), d.forwardTarget(r));
    assertArrayEquals(before, r.body());
  }

  @Test
  void additionalFieldInEnforceIsRefusedWithPathAndNoValue() { // GT-01
    String secret = "SEGREDO-ZZ-991";
    Decision d = run(Fixtures.orders(), postOrder("{\"sku\":\"ABC-1234\",\"quantity\":2,\"" + secret + "\":\"" + secret + "\"}"));
    assertEquals(Decision.Action.DENY, d.action());
    assertEquals(400, d.status());
    assertEquals("contract_violation", d.reason());
    assertEquals("additional_field", d.violation());
    assertEquals("/", d.fieldPath());
    assertFalse(d.toString().contains(secret));
    assertFalse(telemetry.dump().contains(secret));
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
    "{\"sku\":\"ABC-1234\",\"quantity\":0}|/quantity|range",
    "{\"sku\":\"ABC-1234\",\"quantity\":101}|/quantity|range",
    "{\"sku\":\"ABC-1234\",\"quantity\":\"2\"}|/quantity|type",
    "{\"sku\":\"ABC-1234\",\"quantity\":2.5}|/quantity|type",
    "{\"sku\":\"abc-1234\",\"quantity\":2}|/sku|pattern",
    "{\"sku\":\"ABC-12345\",\"quantity\":2}|/sku|max_length",
    "{\"quantity\":2}|/sku|required",
    "{\"sku\":null,\"quantity\":2}|/sku|null",
    "{\"sku\":\"ABC-1234\",\"quantity\":2,\"buyer_cpf\":\"52998224724\"}|/buyer_cpf|format",
    "{\"sku\":\"ABC-1234\",\"quantity\":2,\"buyer_cpf\":\"11111111111\"}|/buyer_cpf|format",
    "{\"sku\":\"ABC-1234\",\"quantity\":2,\"delivery\":\"2026-02-30\"}|/delivery|format",
    "{\"sku\":\"ABC-1234\",\"quantity\":2,\"tags\":[\"gift\",\"vip\"]}|/tags/1|enum",
    "{\"sku\":\"ABC-1234\",\"quantity\":2,\"tags\":[\"gift\",\"gift\",\"gift\",\"gift\"]}|/tags|max_items",
    "[1,2]|/|type",
  })
  void fieldViolationsCarryTypedReasonAndPath(String body, String path, String violation) { // BK-G10, BK-G14
    Decision d = run(Fixtures.orders(), postOrder(body));
    assertEquals(Decision.Action.DENY, d.action(), d.toString());
    assertEquals(400, d.status());
    assertEquals(violation, d.violation());
    assertEquals(path, d.fieldPath());
  }

  @Test
  void formattedCpfWithValidDigitsIsAccepted() {
    Decision d = run(Fixtures.orders(), postOrder("{\"sku\":\"ABC-1234\",\"quantity\":2,\"buyer_cpf\":\"529.982.247-25\"}"));
    assertEquals(Decision.Action.ALLOW, d.action(), d.toString());
  }

  @Test
  void monitorAllowsAndRecordsWouldDeny() { // GT-02, BK-G13
    Decision d = run(Fixtures.orders("monitor"), postOrder("{\"sku\":\"ABC-1234\",\"quantity\":2,\"x\":1}"));
    assertEquals(Decision.Action.ALLOW, d.action());
    assertEquals(1, d.wouldDeny().size());
    assertEquals("additional_field", d.wouldDeny().get(0).type());
    assertEquals("/", d.wouldDeny().get(0).path());
    assertTrue(telemetry.events().stream().anyMatch(e -> e.kind().equals("would_deny")));
  }

  @Test
  void offEvaluatesNothing() {
    Decision d = run(Fixtures.orders("off"), postOrder("{\"anything\":1}"));
    assertEquals(Decision.Action.ALLOW, d.action());
    assertTrue(d.wouldDeny().isEmpty());
  }

  @Test
  void unknownRouteInCompleteSetIs404() { // GT-03, BK-G12
    Decision d = run(Fixtures.orders(), GuardRequest.builder("GET", "/admin").build());
    assertEquals(404, d.status());
    assertEquals("unknown_route", d.reason());
  }

  @Test
  void undeclaredMethodIs405AndUndeclaredContentTypeIs415() {
    assertEquals(405, run(Fixtures.orders(), GuardRequest.builder("DELETE", "/orders").build()).status());
    Decision d = run(Fixtures.orders(), GuardRequest.builder("POST", "/orders").header("Content-Type", "text/xml").body("<a/>").build());
    assertEquals(415, d.status());
    assertEquals(415, run(Fixtures.orders(), GuardRequest.builder("POST", "/orders").body("{}").build()).status());
    Decision charset = run(Fixtures.orders(), GuardRequest.builder("POST", "/orders")
        .header("Content-Type", "application/json; charset=iso-8859-1").body(VALID_ORDER).build());
    assertEquals(415, charset.status());
    Decision utf8 = run(Fixtures.orders(), GuardRequest.builder("POST", "/orders")
        .header("Content-Type", "application/json; charset=UTF-8").body(VALID_ORDER).build());
    assertEquals(Decision.Action.ALLOW, utf8.action(), utf8.toString());
  }

  @Test
  void bodyOnRouteWithoutBodyIsRefused() {
    Decision d = run(Fixtures.orders(), GuardRequest.builder("GET", "/orders/0f8fad5b-d9cb-469f-a165-70867728950e")
        .header("Content-Type", "application/json").body("{}").build());
    assertEquals(415, d.status());
  }

  @Test
  void unknownRouteInPartialSetIsAllowedAndCountedForDiscovery() { // BK-G12, BK-G13
    Decision d = run(Fixtures.ordersPartial(), GuardRequest.builder("GET", "/reports/today").build());
    assertEquals(Decision.Action.ALLOW, d.action());
    assertTrue(telemetry.events().stream().anyMatch(e -> e.kind().equals("unknown_route_seen")));
  }

  @Test
  void pathParametersFollowTheirSchema() {
    assertEquals(Decision.Action.ALLOW,
        run(Fixtures.orders(), GuardRequest.builder("GET", "/orders/0f8fad5b-d9cb-469f-a165-70867728950e").build()).action());
    Decision d = run(Fixtures.orders(), GuardRequest.builder("GET", "/orders/123").build());
    assertEquals(400, d.status());
    assertEquals("path:id", d.fieldPath());
    assertEquals("format", d.violation());
  }

  @Test
  void queryParametersFollowTheirSchemaAndDuplicatesNeedArrays() { // BK-G20
    String base = "/orders/0f8fad5b-d9cb-469f-a165-70867728950e";
    assertEquals(Decision.Action.ALLOW,
        run(Fixtures.orders(), GuardRequest.builder("GET", base + "?fields=full&expand=a&expand=b").build()).action());
    Decision dup = run(Fixtures.orders(), GuardRequest.builder("GET", base + "?fields=full&fields=summary").build());
    assertEquals("ambiguous_input", dup.reason());
    assertEquals("duplicate_parameter", dup.violation());
    assertEquals("query:fields", dup.fieldPath());
    Decision unknown = run(Fixtures.orders(), GuardRequest.builder("GET", base + "?debug=1").build());
    assertEquals("additional_field", unknown.violation());
    assertEquals("query", unknown.fieldPath());
    Decision tooMany = run(Fixtures.orders(), GuardRequest.builder("GET", base + "?expand=a&expand=b&expand=c&expand=d&expand=e").build());
    assertEquals("max_items", tooMany.violation());
  }

  @Test
  void formBodyIsValidatedLikeAnObject() {
    GuardRequest ok = GuardRequest.builder("POST", "/login").header("Content-Type", "application/x-www-form-urlencoded")
        .body("user=ana%40example.com&remember=on").build();
    assertEquals(Decision.Action.ALLOW, run(Fixtures.orders(), ok).action());
    GuardRequest dup = GuardRequest.builder("POST", "/login").header("Content-Type", "application/x-www-form-urlencoded")
        .body("user=a&user=b").build();
    assertEquals("duplicate_parameter", run(Fixtures.orders(), dup).violation());
  }

  @Test
  void bodyOverLimitIs413AndOpaqueRoutesSkipBodyRules() { // GT-06, BK-G22
    String big = "{\"sku\":\"ABC-1234\",\"quantity\":2,\"note\":\"" + "a".repeat(5000) + "\"}";
    Decision d = run(Fixtures.orders(), postOrder(big));
    assertEquals(413, d.status());
    assertEquals("body_too_large", d.reason());
    byte[] blob = new byte[200_000];
    blob[0] = (byte) 0xff;
    GuardRequest up = GuardRequest.builder("PUT", "/uploads/report-1")
        .header("Content-Type", "application/octet-stream").body(blob).build();
    assertEquals(Decision.Action.ALLOW, run(Fixtures.orders(), up).action());
    assertEquals(java.util.List.of("PUT /uploads/{name}"), GuardDoctor.opaqueRoutes(Fixtures.orders()));
  }

  @Test
  void bodyLimitDefaultsToOneMebibyte() {
    String json = Fixtures.text("orders.guard.json").replace("\"max_body_bytes\": 4096,", "");
    ContractSet set = ContractCompiler.compile(json.getBytes(StandardCharsets.UTF_8));
    String big = "{\"sku\":\"ABC-1234\",\"quantity\":2,\"note\":\"" + "a".repeat(1024 * 1024) + "\"}";
    assertEquals(413, run(set, postOrder(big)).status());
  }
}
