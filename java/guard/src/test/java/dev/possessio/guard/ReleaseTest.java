// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static dev.possessio.guard.Fixtures.postOrder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Vínculo com o manifesto de release: GT-12, GT-13, GT-14 (BK-G50..G52). */
class ReleaseTest {
  static final Instant T0 = Instant.parse("2026-12-01T12:00:00Z");
  static final String N1 = "2026.11.1", N = "2026.12.0";
  final RecordingTelemetry telemetry = new RecordingTelemetry();
  final BundleVerifier verifier = new BundleVerifier(Keys.HUMANS, Keys.CONTROL_PLANE);
  final ReleaseBinding binding = new ReleaseBinding(Keys.PIPELINES, Duration.ofHours(2), telemetry);
  final GuardService service = new GuardService(telemetry, verifier, binding);

  /** N-1 aceita {@code note}; N troca {@code note} por {@code comment}. */
  static ContractSet release(String rel, boolean renamed) {
    String json = Fixtures.text("orders.guard.json").replace("\"release\": \"2026.11.1\"", "\"release\": \"" + rel + "\"");
    if (renamed) json = json.replace("\"note\": {", "\"comment\": {");
    return ContractCompiler.compile(json.getBytes(StandardCharsets.UTF_8));
  }

  static final String WITH_NOTE = "{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"hi\"}";
  static final String WITH_COMMENT = "{\"sku\":\"ABC-1234\",\"quantity\":1,\"comment\":\"hi\"}";

  void setUpTwoReleases(List<VirtualPatch> n1Patches) {
    service.installBundle(BundleTest.human(1, release(N1, false), n1Patches, "alice"));
    service.installBundle(BundleTest.human(1, release(N, true), List.of(), "alice"));
    binding.accept(Keys.manifest(N1, "orders-blue", Keys.ORDER_ROUTES, ""), T0.minus(Duration.ofDays(10)));
  }

  @Test
  void releaseComesFromTheManifestNeverFromAHeader() { // GT-12, BK-G50
    setUpTwoReleases(List.of());
    for (String h : List.of("Possessio-Release", "X-Release", "X-App-Version")) {
      GuardRequest r = GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json").header(h, N)
          .body(WITH_COMMENT).build();
      assertEquals(400, service.evaluate(r, "orders-blue", T0).status(), h);
    }
    assertEquals(Decision.Action.ALLOW, service.evaluate(postOrder(WITH_NOTE), "orders-blue", T0).action());
  }

  @Test
  void manifestNeedsAPipelineSignatureAndUnknownClusterFailsClosed() {
    SignedEnvelope forged = Keys.manifest(N, "orders-blue", Keys.ORDER_ROUTES, "").withSignatures(List.of())
        .sign("deploy-1", "pipeline", Keys.MALLORY.getPrivate());
    assertThrows(CompileException.class, () -> binding.accept(forged, T0));
    setUpTwoReleases(List.of());
    assertEquals(503, service.evaluate(postOrder(WITH_NOTE), "orders-green", T0).status());
  }

  @Test
  void rollingDeploymentAcceptsBothReleasesUntilTheWindowCloses() { // GT-13, BK-G51
    setUpTwoReleases(List.of());
    binding.accept(Keys.manifest(N, "orders-blue", Keys.ORDER_ROUTES, ""), T0);
    Instant during = T0.plus(Duration.ofMinutes(90)), after = T0.plus(Duration.ofHours(3));
    assertEquals(Decision.Action.ALLOW, service.evaluate(postOrder(WITH_NOTE), "orders-blue", during).action());
    assertEquals(Decision.Action.ALLOW, service.evaluate(postOrder(WITH_COMMENT), "orders-blue", during).action());
    assertEquals(400, service.evaluate(postOrder(WITH_NOTE), "orders-blue", after).status());
    assertEquals(Decision.Action.ALLOW, service.evaluate(postOrder(WITH_COMMENT), "orders-blue", after).action());
    assertTrue(telemetry.events().stream().anyMatch(e -> e.kind().equals("rollout_started")));
  }

  @Test
  void patchesForTheOldReleaseStayUntilTheManifestConfirmsItIsGone() { // BK-G51
    VirtualPatch block = VirtualPatch.compile(Fixtures.text("patch-note-sqli.json")
        .replace("\"action\": \"deny_match\",\n  \"match\": {\"pattern\": \".*('|--|;).*\"},", "\"action\": \"block_route\",")
        .replace(", \"field\": \"/note\"", "").replace("\"route\": \"POST /orders\"", "\"route\": \"GET /orders/{id}\"")
        .getBytes(StandardCharsets.UTF_8), release(N1, false));
    setUpTwoReleases(List.of(block));
    binding.accept(Keys.manifest(N, "orders-blue", Keys.ORDER_ROUTES, ""), T0);
    GuardRequest get = GuardRequest.builder("GET", "/orders/0f8fad5b-d9cb-469f-a165-70867728950e").build();
    Instant after = T0.plus(Duration.ofHours(3));
    assertEquals(403, service.evaluate(get, "orders-blue", after).status());
    binding.confirmRetired("orders-blue", N1);
    assertEquals(Decision.Action.ALLOW, service.evaluate(get, "orders-blue", after).action());
  }

  @Test
  void driftWithoutASignedManifestIsAnIncidentNotLearning() { // GT-14, BK-G52
    binding.accept(Keys.manifest(N1, "orders-blue", "\"POST /orders\"", ""), T0);
    DriftMonitor drift = new DriftMonitor(binding, telemetry);
    assertEquals(false, drift.observe("orders-blue", "POST /orders", T0));
    assertTrue(drift.observe("orders-blue", "POST /orders/export", T0));
    assertTrue(telemetry.events().stream().anyMatch(e -> e.kind().equals("drift_incident")));
    assertTrue(drift.hasOpenIncident("orders", N1));
  }

  @Test
  void manifestFixMovesMatchingPatchesToMonitor() { // BK-G35 com BK-G50
    VirtualPatch p = VirtualPatch.compile(Fixtures.resource("patch-note-sqli.json"), release(N1, false));
    ReleaseManifest m = ReleaseManifest.verify(Keys.manifest(N1, "orders-blue", Keys.ORDER_ROUTES, "\"CWE-89\""), Keys.PIPELINES);
    PatchLifecycle life = new PatchLifecycle(telemetry);
    assertEquals(Mode.MONITOR, life.onManifest(p, m, T0).mode());
    ReleaseManifest other = ReleaseManifest.verify(Keys.manifest(N1, "orders-blue", Keys.ORDER_ROUTES, "\"CWE-79\""), Keys.PIPELINES);
    assertEquals(Mode.ENFORCE, life.onManifest(p, other, T0).mode());
  }
}
