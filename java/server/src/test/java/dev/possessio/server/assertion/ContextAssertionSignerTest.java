// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.assertion;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.server.Json;
import dev.possessio.server.mode.Mode;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/** Possessio-Context assinado pelo gate (BK-X10, BK-X12, BK-X15). */
class ContextAssertionSignerTest {
  static final Map<String, Object> GATE_JWK = Map.of("kty", "EC", "crv", "P-256",
      "x", "uVfssYE0AM68avxtqcdEurMVeKJ11jqY9bnB6EmLb3o", "y", "mk8GQ_tHOukaeOjqF7AO7IYBUzinRQS6xbjQnhbFn_M",
      "d", "bwXN3tbhLS878SEU9rOBYn3Sn-n98XkyDJONbvkdS2A");
  static final Map<String, Object> NEXT_JWK = Map.of("kty", "EC", "crv", "P-256",
      "x", "UnaGmFewRRVVwpBAf2VbuU7rgoAeS9E8xzlGCnT0XBI", "y", "1sFkdqGPdUr-iaBn-sJLcWiHWKNaFi6rYG5o1aRpb6s",
      "d", "dj2VlDto6VN9q5snHn5K2ESHt5_S90CBj-dhfvsd0kk");

  final AtomicLong now = new AtomicLong(1_800_000_000L);
  final Clock clock = new Clock() {
    public ZoneOffset getZone() { return ZoneOffset.UTC; }
    public Clock withZone(ZoneId z) { return this; }
    public Instant instant() { return Instant.ofEpochSecond(now.get()); }
  };

  static ContextClaims claims() {
    return new ContextClaims("accounts-api", "user-1", Optional.of("device-1"), Optional.of("jkt-1"), Optional.empty(),
        Optional.of("1"), List.of("pwd"), Mode.MONITOR, "GET", "https://api.example.com/v1/accounts", "req-1");
  }

  static Map<String, Object> part(String jws, int i) {
    return Json.parseObject(new String(Base64.getUrlDecoder().decode(jws.split("\\.")[i]), StandardCharsets.UTF_8));
  }

  @Test
  void signsBoundShortLivedAssertion() throws Exception {
    AssertionKeyRing ring = new AssertionKeyRing(LocalAssertionKey.fromJwk("gate-1", GATE_JWK), clock);
    ContextAssertionSigner signer = new ContextAssertionSigner(ring, "https://gate.internal.example.com", Duration.ofSeconds(30), clock);
    String jws = signer.sign(claims());

    Map<String, Object> h = part(jws, 0);
    assertEquals(Map.of("alg", "ES256", "typ", "possessio-context+jwt", "kid", "gate-1"), h);
    Map<String, Object> c = part(jws, 1);
    assertEquals("https://gate.internal.example.com", c.get("iss"));
    assertEquals("accounts-api", c.get("aud"));
    assertEquals(1_800_000_000L, c.get("iat"));
    assertEquals(1_800_000_030L, c.get("exp"));
    assertEquals("user-1", c.get("sub"));
    assertEquals("device-1", c.get("device_id"));
    assertEquals("jkt-1", c.get("jkt"));
    assertFalse(c.containsKey("x5t#S256"), "claim ausente quando não houve certificado");
    assertEquals(List.of("pwd"), c.get("amr"));
    assertEquals("monitor", c.get("mode"));
    assertEquals("GET", c.get("htm"));
    assertEquals("https://api.example.com/v1/accounts", c.get("htu"));
    assertEquals("req-1", c.get("rid"));
    assertTrue(((String) c.get("jti")).length() >= 22);

    String[] p = jws.split("\\.");
    Signature v = Signature.getInstance("SHA256withECDSAinP1363Format");
    v.initVerify(LocalAssertionKey.fromJwk("gate-1", GATE_JWK).publicKey());
    v.update((p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII));
    assertTrue(v.verify(Base64.getUrlDecoder().decode(p[2])));

    assertNotEquals(part(signer.sign(claims()), 1).get("jti"), c.get("jti"), "jti novo a cada asserção");
  }

  @Test
  void lifetimeAbove30SecondsIsRefused() { // BK-X10
    AssertionKeyRing ring = new AssertionKeyRing(LocalAssertionKey.fromJwk("gate-1", GATE_JWK), clock);
    assertThrows(IllegalArgumentException.class,
        () -> new ContextAssertionSigner(ring, "https://gate.internal.example.com", Duration.ofSeconds(31), clock));
  }

  @Test
  void anonymousAssertionHasNoSubject() {
    AssertionKeyRing ring = new AssertionKeyRing(LocalAssertionKey.fromJwk("gate-1", GATE_JWK), clock);
    ContextAssertionSigner signer = new ContextAssertionSigner(ring, "https://gate.internal.example.com", Duration.ofSeconds(30), clock);
    ContextClaims anon = new ContextClaims("accounts-api", null, Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.empty(), List.of(), Mode.MONITOR, "GET", "https://api.example.com/v1/accounts", "req-2");
    assertNull(part(signer.sign(anon), 1).get("sub"));
    assertFalse(part(signer.sign(anon), 1).containsKey("sub"));
  }

  @Test
  void rotationPublishesBeforeUseAndKeepsOldKey() { // BK-X12
    AssertionKeyRing ring = new AssertionKeyRing(LocalAssertionKey.fromJwk("gate-1", GATE_JWK), clock);
    assertEquals(List.of("gate-1"), kids(ring.jwks()));
    ring.publish(LocalAssertionKey.fromJwk("gate-2", NEXT_JWK));
    assertEquals(List.of("gate-1", "gate-2"), kids(ring.jwks()));
    assertEquals("gate-1", ring.active().kid(), "publicar não ativa");
    assertThrows(IllegalStateException.class, () -> ring.activate("gate-3"), "só ativa chave publicada");
    assertThrows(IllegalStateException.class, () -> ring.activate("gate-2"), "precisa esperar o prazo de publicação");
    now.addAndGet(AssertionKeyRing.DEFAULT_PUBLISH_LEAD.getSeconds());
    ring.activate("gate-2");
    assertEquals("gate-2", ring.active().kid());
    assertEquals(List.of("gate-1", "gate-2"), kids(ring.jwks()), "a antiga continua publicada");
    now.addAndGet(AssertionKeyRing.DEFAULT_RETIRE_AFTER.getSeconds());
    assertEquals(List.of("gate-2"), kids(ring.jwks()), "sai depois de exp + tolerância");
    assertFalse(ring.jwks().contains("\"d\""), "JWKS nunca tem a parte privada");
  }

  @SuppressWarnings("unchecked")
  static List<String> kids(String jwks) {
    return ((List<Object>) Json.parseObject(jwks).get("keys")).stream().map(k -> (String) ((Map<String, Object>) k).get("kid")).sorted().toList();
  }
}
