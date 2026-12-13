// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static dev.possessio.guard.Fixtures.VALID_ORDER;
import static dev.possessio.guard.Fixtures.postOrder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Aprendizado só como proposta e promoção automática que só aperta: GT-15, GT-17, GT-25 (BK-G60..G66). */
class LearningTest {
  static final Instant T0 = Instant.parse("2026-11-01T00:00:00Z");
  static final String ROUTE = "POST /orders";
  final RecordingTelemetry telemetry = new RecordingTelemetry();

  static Sample s(String id, String identity, int day, int noteLength) {
    return Sample.builder(id, identity, ROUTE, "2026.11.1", T0.plus(Duration.ofDays(day)))
        .field("/note", noteLength).field("/sku", 8).build();
  }

  /** 60 identidades legítimas, 20 amostras cada, notas de até 20 caracteres, ao longo de 14 dias. */
  static List<Sample> legit() {
    List<Sample> out = new ArrayList<>();
    for (int i = 0; i < 60; i++) for (int k = 0; k < 20; k++) out.add(s("s-" + i + "-" + k, "user-" + i, (i + k) % 14, 5 + (i * 7 + k) % 16));
    return out;
  }

  @Test
  void proposalTightensFromLegitimateTrafficAndStatesItsCoverage() { // BK-G60, BK-G63
    Proposal p = new Learner().propose(Fixtures.orders("monitor"), ROUTE, legit());
    assertEquals(20, p.proposedMaxLength("/note"));
    assertFalse(p.widens());
    assertEquals(60, p.coverage().identities());
    assertTrue(p.coverage().samples() > 900);
    assertEquals(13, p.coverage().spanDays());
    assertEquals(Set.of("2026.11.1"), p.coverage().releases());
    assertEquals(Mode.ENFORCE, p.proposed().route(ROUTE).mode());
  }

  @Test
  void poisoningIdentityIsCappedAndCannotWiden() { // GT-15, BK-G61
    List<Sample> all = new ArrayList<>(legit());
    for (int k = 0; k < 520; k++) all.add(s("m-" + k, "mallory", k % 14, 130));
    Proposal p = new Learner().propose(Fixtures.orders("monitor"), ROUTE, all);
    assertTrue(p.proposedMaxLength("/note") <= 20, "max " + p.proposedMaxLength("/note"));
    assertTrue(p.coverage().maxShareOfOneIdentity() <= 0.05 + 1e-9, "share " + p.coverage().maxShareOfOneIdentity());
    assertFalse(p.widens());
    assertTrue(p.coverage().rareValues() > 0);
  }

  @Test
  void excludedSamplesNeverTeach() { // BK-G61
    List<Sample> all = new ArrayList<>(legit());
    for (int i = 0; i < 10; i++) {
      all.add(Sample.builder("r-" + i, "x-" + i, ROUTE, "2026.11.1", T0).field("/note", 120).refused().build());
      all.add(Sample.builder("e-" + i, "y-" + i, ROUTE, "2026.11.1", T0).field("/note", 120).exceptionList().build());
      all.add(Sample.builder("n-" + i, "z-" + i, ROUTE, "2026.11.1", T0).field("/note", 120).identityAgeDays(1).build());
      all.add(Sample.builder("u-" + i, "w-" + i, ROUTE, "2026.11.1", T0).field("/note", 120).unsignedRelease().build());
      all.add(Sample.builder("i-" + i, "v-" + i, ROUTE, "2026.11.1", T0).field("/note", 120).openIncident().build());
      all.add(Sample.builder("d-" + i, "q-" + i, ROUTE, "2026.11.1", T0).field("/note", 120).diverted().build());
    }
    Proposal p = new Learner().propose(Fixtures.orders("monitor"), ROUTE, all);
    assertEquals(20, p.proposedMaxLength("/note"));
    assertFalse(p.coverage().allSignedReleases());
  }

  @Test
  void heldOutRefusalBlocksPromotion() { // GT-17, BK-G64
    List<Sample> all = new ArrayList<>(legit());
    String heldId = null;
    for (int k = 0; heldId == null; k++) if (Learner.isHeldOut("h-" + k)) heldId = "h-" + k;
    all.add(s(heldId, "user-1", 3, 60));
    Proposal p = new Learner().propose(Fixtures.orders("monitor"), ROUTE, all);
    assertEquals(1, p.heldOutRefusals());
    Readiness.Report r = Readiness.of(p, 0, 2, 14, false, List.of(postOrder(VALID_ORDER)));
    assertFalse(r.ready());
    assertTrue(r.reasons().toString().contains("held-out"));
  }

  @Test
  void readinessNeedsEveryCriterion() { // BK-G65
    Proposal p = new Learner().propose(Fixtures.orders("monitor"), ROUTE, legit());
    List<GuardRequest> corpus = List.of(postOrder(VALID_ORDER));
    assertTrue(Readiness.of(p, 0, 2, 14, false, corpus).ready(), Readiness.of(p, 0, 2, 14, false, corpus).reasons().toString());
    assertFalse(Readiness.of(p, 1, 2, 14, false, corpus).ready());
    assertFalse(Readiness.of(p, 0, 1, 14, false, corpus).ready());
    assertFalse(Readiness.of(p, 0, 2, 6, false, corpus).ready());
    assertFalse(Readiness.of(p, 0, 2, 14, true, corpus).ready());
    String longNote = "{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"" + "a".repeat(40) + "\"}";
    assertFalse(Readiness.of(p, 0, 2, 14, false, List.of(postOrder(longNote))).ready());
    Proposal few = new Learner().propose(Fixtures.orders("monitor"), ROUTE, legit().subList(0, 400));
    assertFalse(Readiness.of(few, 0, 2, 14, false, corpus).ready());
  }

  @Test
  void tighteningIsPromotedThenDemotedOnSpikeAndWideningWaitsForHumans() { // GT-25, BK-G62, BK-G65, BK-G66
    BundleVerifier verifier = new BundleVerifier(Keys.HUMANS, Keys.CONTROL_PLANE);
    GuardService service = new GuardService(telemetry, verifier, null);
    service.installBundle(BundleTest.human(1, Fixtures.orders("monitor"), List.of(), "alice"));
    Promoter promoter = new Promoter("cp-1", Keys.CONTROL.getPrivate(), verifier, telemetry);
    Instant now = T0.plus(Duration.ofDays(15));

    Proposal p = new Learner().propose(Fixtures.orders("monitor"), ROUTE, legit());
    Readiness.Report ready = Readiness.of(p, 0, 2, 14, false, List.of(postOrder(VALID_ORDER)));
    Optional<SignedEnvelope> promo = promoter.promote(p, ready, now);
    assertTrue(promo.isPresent());
    assertTrue(service.installBundle(promo.get()));
    String longNote = "{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"" + "a".repeat(40) + "\"}";
    assertEquals(400, service.evaluate(postOrder(longNote)).status());
    assertTrue(telemetry.events().stream().anyMatch(e -> e.kind().equals("promotion_automatic")));

    Optional<SignedEnvelope> demo = promoter.dailyRecheck("orders", "2026.11.1", ROUTE,
        new Promoter.Signals(0.20, 0.01, false, false, false), now.plus(Duration.ofDays(1)));
    assertTrue(demo.isPresent());
    assertTrue(service.installBundle(demo.get()));
    assertEquals(Decision.Action.ALLOW, service.evaluate(postOrder(longNote)).action());
    assertTrue(telemetry.events().stream().anyMatch(e -> e.kind().equals("page_owner")));

    Proposal again = new Learner().propose(service.current().contracts(), ROUTE, legit());
    assertTrue(promoter.promote(again, Readiness.of(again, 0, 2, 14, false, List.of(postOrder(VALID_ORDER))), now.plus(Duration.ofDays(3))).isEmpty());
    assertTrue(telemetry.events().stream().anyMatch(e -> e.kind().equals("promotion_blocked")));

    Proposal widening = Proposal.of(service.current().contracts(), BundleTest.notes(500), ROUTE);
    assertTrue(widening.widens());
    Readiness.Report r = Readiness.of(widening, 0, 2, 14, false, List.of(postOrder(VALID_ORDER)));
    assertTrue(promoter.promote(widening, r, now.plus(Duration.ofDays(30))).isEmpty());
    assertTrue(telemetry.events().stream().anyMatch(e -> e.kind().equals("proposal_needs_human")));
  }

  @Test
  void quietRecheckKeepsThePromotion() {
    BundleVerifier verifier = new BundleVerifier(Keys.HUMANS, Keys.CONTROL_PLANE);
    verifier.accept(BundleTest.human(1, Fixtures.orders("monitor"), List.of(), "alice"));
    Promoter promoter = new Promoter("cp-1", Keys.CONTROL.getPrivate(), verifier, telemetry);
    Proposal p = new Learner().propose(Fixtures.orders("monitor"), ROUTE, legit());
    verifier.accept(promoter.promote(p, Readiness.of(p, 0, 2, 14, false, List.of(postOrder(VALID_ORDER))), T0).orElseThrow());
    assertTrue(promoter.dailyRecheck("orders", "2026.11.1", ROUTE, new Promoter.Signals(0.012, 0.01, false, false, false), T0).isEmpty());
    assertTrue(promoter.dailyRecheck("orders", "2026.11.1", ROUTE, new Promoter.Signals(0.0, 0.01, true, false, false), T0).isPresent());
  }
}
