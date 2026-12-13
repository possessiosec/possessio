// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.context;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.server.InMemoryReplayCache;
import dev.possessio.server.Json;
import dev.possessio.server.JwksKeyResolver;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Casos {@code context} de spec/contract/gate-cases.json (BK-X11). */
class ContextVerifierContractTest {
  @SuppressWarnings("unchecked")
  static List<Map<String, Object>> cases() throws Exception {
    Map<String, Object> root = Json.parseObject(Files.readString(Path.of(System.getProperty("possessio.gateContract"))));
    List<Map<String, Object>> out = new ArrayList<>();
    for (Object o : (List<Object>) root.get("cases")) {
      Map<String, Object> c = (Map<String, Object>) o;
      if ("context".equals(c.get("kind"))) out.add(c);
    }
    return out;
  }

  static ContextVerifier verifier(Map<String, Object> cfg) {
    Clock clock = Clock.fixed(Instant.ofEpochSecond(((Number) cfg.get("now")).longValue()), ZoneOffset.UTC);
    String jwks = toJson(cfg.get("jwks"));
    return ContextVerifier.builder()
        .keys(new JwksKeyResolver(() -> jwks, Duration.ofSeconds(30), clock))
        .issuer((String) cfg.get("issuer"))
        .audience((String) cfg.get("audience"))
        .clock(clock)
        .clockSkew(Duration.ofSeconds(((Number) cfg.get("skew")).longValue()))
        .replayCache(new InMemoryReplayCache(clock))
        .build();
  }

  @SuppressWarnings("unchecked")
  @Test
  void passesTheContextContract() throws Exception {
    List<String> failures = new ArrayList<>();
    List<Map<String, Object>> cases = cases();
    for (Map<String, Object> c : cases) {
      ContextVerifier v = verifier((Map<String, Object>) c.get("config"));
      List<Object> steps = (List<Object>) c.get("steps");
      for (int i = 0; i < steps.size(); i++) {
        Map<String, Object> step = (Map<String, Object>) steps.get(i);
        Map<String, Object> r = (Map<String, Object>) step.get("request");
        Map<String, Object> e = (Map<String, Object>) step.get("expect");
        List<String> headers = new ArrayList<>();
        for (Object h : (List<Object>) r.get("headers")) headers.add((String) h);
        String got;
        try {
          got = "ok " + v.verify(headers, (String) r.get("method"), (String) r.get("htu")).subject();
        } catch (ContextVerificationException ex) {
          got = "no " + ex.reason().name();
        }
        String want = Boolean.TRUE.equals(e.get("ok")) ? "ok " + e.get("sub") : "no " + e.get("reason");
        if (!want.equals(got)) failures.add(c.get("id") + "#" + (i + 1) + ": esperado " + want + ", obtido " + got);
      }
    }
    assertEquals(List.of(), failures);
    assertEquals(21, cases.size());
  }

  @Test
  void builderRequiresIssuerAudienceAndKeys() {
    assertThrows(IllegalStateException.class, () -> ContextVerifier.builder().build());
  }

  @SuppressWarnings("unchecked")
  @Test
  void verifiedContextExposesIdentifiers() throws Exception {
    Map<String, Object> c = cases().stream().filter(x -> "context-ok".equals(x.get("id"))).findFirst().orElseThrow();
    Map<String, Object> step = (Map<String, Object>) ((List<Object>) c.get("steps")).get(0);
    Map<String, Object> r = (Map<String, Object>) step.get("request");
    VerifiedContext vc = verifier((Map<String, Object>) c.get("config")).verify((List<String>) (List<?>) r.get("headers"), "GET", (String) r.get("htu"));
    assertEquals("user-1", vc.subject());
    assertEquals("enforce", vc.mode());
    assertTrue(vc.jkt().isPresent());
    assertTrue(vc.deviceId().isEmpty());
    assertEquals("req-1", vc.requestId());
  }

  @SuppressWarnings("unchecked")
  static String toJson(Object o) {
    if (o instanceof Map<?, ?> m) {
      List<String> parts = new ArrayList<>();
      for (Map.Entry<String, Object> e : ((Map<String, Object>) m).entrySet()) parts.add(toJson(e.getKey()) + ":" + toJson(e.getValue()));
      return "{" + String.join(",", parts) + "}";
    }
    if (o instanceof List<?> l) {
      List<String> parts = new ArrayList<>();
      for (Object x : l) parts.add(toJson(x));
      return "[" + String.join(",", parts) + "]";
    }
    if (o instanceof String s) return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    return String.valueOf(o);
  }
}
