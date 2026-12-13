// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** GT-04 e BK-G24: o corpus diferencial inteiro é recusado como ambiguidade, nada é normalizado. */
class AmbiguityTest {
  final Guard guard = new Guard(new RecordingTelemetry());

  static Stream<Arguments> corpus() {
    Object root = StrictJson.parse(Fixtures.resource("ambiguity-corpus.json"));
    @SuppressWarnings("unchecked") List<Object> cases = (List<Object>) ((Map<String, Object>) root).get("cases");
    List<Arguments> out = new ArrayList<>();
    for (Object o : cases) {
      @SuppressWarnings("unchecked") Map<String, Object> c = (Map<String, Object>) o;
      GuardRequest.Builder b = GuardRequest.builder((String) c.get("method"), (String) c.get("target"));
      @SuppressWarnings("unchecked") List<Object> hs = (List<Object>) c.get("headers");
      for (Object h : hs) {
        @SuppressWarnings("unchecked") List<Object> kv = (List<Object>) h;
        b.header((String) kv.get(0), (String) kv.get(1));
      }
      if (c.containsKey("body")) b.body(((String) c.get("body")).getBytes(StandardCharsets.UTF_8));
      if (c.containsKey("body_hex")) b.body(HexFormat.of().parseHex((String) c.get("body_hex")));
      out.add(Arguments.of(c.get("name"), b.build()));
    }
    return out.stream();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("corpus")
  void everyAmbiguousCaseIsRefused(String name, GuardRequest r) {
    Decision d = guard.evaluate(Policy.of(Fixtures.orders()), r);
    assertEquals(Decision.Action.DENY, d.action(), name + " " + d);
    assertEquals(400, d.status(), name + " " + d);
    assertEquals("ambiguous_input", d.reason(), name + " " + d);
  }

  @Test
  void corpusIsNotTrivial() {
    assertTrue(corpus().count() >= 40);
  }

  @Test
  void ambiguityInMonitorIsRecordedNotNormalized() {
    GuardRequest r = GuardRequest.builder("GET", "/orders/%2e%2e/admin").build();
    Decision d = guard.evaluate(Policy.of(Fixtures.orders("monitor")), r);
    assertEquals(Decision.Action.ALLOW, d.action());
    assertEquals("encoded_dot", d.wouldDeny().get(0).type());
    assertEquals("/orders/%2e%2e/admin", d.forwardTarget(r));
  }

  @Test
  void contentLengthThatMatchesIsFine() {
    String body = "{\"sku\":\"ABC-1234\",\"quantity\":2}";
    GuardRequest r = GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json")
        .header("content-length", String.valueOf(body.length())).body(body).build();
    assertEquals(Decision.Action.ALLOW, guard.evaluate(Policy.of(Fixtures.orders()), r).action());
  }

  @Test
  void identityContentEncodingIsFine() {
    GuardRequest r = GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json")
        .header("Content-Encoding", "identity").body("{\"sku\":\"ABC-1234\",\"quantity\":2}").build();
    assertEquals(Decision.Action.ALLOW, guard.evaluate(Policy.of(Fixtures.orders()), r).action());
  }

  @Test
  void integerAtTheSafeLimitParses() {
    Object v = StrictJson.parse("{\"a\":9007199254740991}".getBytes(StandardCharsets.UTF_8));
    assertEquals(9007199254740991L, ((Number) ((Map<?, ?>) v).get("a")).longValue());
  }
}
