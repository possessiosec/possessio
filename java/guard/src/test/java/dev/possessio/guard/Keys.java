// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Map;

/** Chaves ES256 de teste: duas pessoas, o plano de controle e o pipeline de deploy. */
final class Keys {
  static final KeyPair ALICE = ec(), BOB = ec(), CONTROL = ec(), PIPELINE = ec(), MALLORY = ec();
  static final Map<String, PublicKey> HUMANS = Map.of("alice", ALICE.getPublic(), "bob", BOB.getPublic());
  static final Map<String, PublicKey> CONTROL_PLANE = Map.of("cp-1", CONTROL.getPublic());
  static final Map<String, PublicKey> PIPELINES = Map.of("deploy-1", PIPELINE.getPublic());

  private Keys() {}

  static KeyPair ec() {
    try {
      KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
      g.initialize(new ECGenParameterSpec("secp256r1"));
      return g.generateKeyPair();
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static SignedEnvelope manifest(String release, String cluster, String routes, String fixes) {
    String json = "{\"format\":\"possessio-release/1\",\"application\":\"orders\",\"release\":\"" + release
        + "\",\"upstream_cluster\":\"" + cluster + "\",\"artifact_sha256\":\"" + "ab".repeat(32)
        + "\",\"openapi_sha256\":\"" + "cd".repeat(32) + "\",\"routes\":[" + routes + "],\"fixes\":[" + fixes
        + "],\"issued_at\":\"2026-11-28T10:00:00Z\"}";
    return SignedEnvelope.unsigned(json.getBytes(StandardCharsets.UTF_8)).sign("deploy-1", "pipeline", PIPELINE.getPrivate());
  }

  static final String ORDER_ROUTES = "\"POST /orders\",\"GET /orders/{id}\",\"PUT /uploads/{name}\",\"POST /login\"";
}
