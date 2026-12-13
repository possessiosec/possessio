// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static dev.possessio.guard.Fixtures.postOrder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Pacote assinado do guard: GT-16 (BK-G62, BK-G81, BK-R14) e último válido em vigor (BK-G90). */
class BundleTest {
  static ContractSet notes(int maxLength) {
    String json = Fixtures.text("orders.guard.json").replace("\"max_length\": 140", "\"max_length\": " + maxLength);
    return ContractCompiler.compile(json.getBytes(StandardCharsets.UTF_8));
  }

  static SignedEnvelope human(long seq, ContractSet c, List<VirtualPatch> p, String... who) {
    SignedEnvelope e = GuardBundle.build(seq, GuardBundle.Kind.HUMAN, c, p);
    for (String w : who) e = e.sign(w, "human", (w.equals("alice") ? Keys.ALICE : w.equals("bob") ? Keys.BOB : Keys.MALLORY).getPrivate());
    return e;
  }

  final BundleVerifier verifier = new BundleVerifier(Keys.HUMANS, Keys.CONTROL_PLANE);

  @Test
  void firstBundleNeedsOneHumanAndUnsignedIsRefused() { // BK-G81
    assertThrows(BundleRefusedException.class, () -> verifier.accept(GuardBundle.build(1, GuardBundle.Kind.HUMAN, notes(140), List.of())));
    assertThrows(BundleRefusedException.class, () -> verifier.accept(human(1, notes(140), List.of(), "mallory")));
    Policy p = verifier.accept(human(1, notes(140), List.of(), "alice"));
    assertEquals(notes(140).digest(), p.contracts().digest());
  }

  @Test
  void wideningNeedsTwoDistinctHumans() { // GT-16, BK-R14
    verifier.accept(human(1, notes(140), List.of(), "alice"));
    BundleRefusedException e = assertThrows(BundleRefusedException.class, () -> verifier.accept(human(2, notes(500), List.of(), "alice")));
    assertTrue(e.getMessage().contains("two"), e.getMessage());
    SignedEnvelope twiceAlice = human(2, notes(500), List.of(), "alice", "alice");
    assertThrows(BundleRefusedException.class, () -> verifier.accept(twiceAlice));
    verifier.accept(human(2, notes(500), List.of(), "alice", "bob"));
  }

  @Test
  void tighteningNeedsOneHuman() {
    verifier.accept(human(1, notes(140), List.of(), "alice"));
    verifier.accept(human(2, notes(100), List.of(), "bob"));
  }

  @Test
  void sequenceCannotGoBack() {
    verifier.accept(human(5, notes(140), List.of(), "alice"));
    assertThrows(BundleRefusedException.class, () -> verifier.accept(human(5, notes(100), List.of(), "alice")));
    assertThrows(BundleRefusedException.class, () -> verifier.accept(human(4, notes(100), List.of(), "alice")));
  }

  @Test
  void removingAPatchOrDemotingByHandIsWidening() {
    VirtualPatch p = VirtualPatch.compile(Fixtures.resource("patch-note-sqli.json"), notes(140));
    verifier.accept(human(1, notes(140), List.of(p), "alice"));
    assertThrows(BundleRefusedException.class, () -> verifier.accept(human(2, notes(140), List.of(), "alice")));
    verifier.accept(human(2, notes(140), List.of(), "alice", "bob"));
  }

  @Test
  void wideningDetectorCoversModesRoutesAndFields() {
    ContractSet base = Fixtures.orders();
    assertTrue(ContractDiff.widens(base, Fixtures.orders("monitor")));
    assertTrue(ContractDiff.widens(base, Fixtures.ordersPartial()));
    assertTrue(ContractDiff.widens(base, notes(141)));
    assertEquals(false, ContractDiff.widens(base, notes(139)));
    assertEquals(false, ContractDiff.widens(Fixtures.orders("monitor"), base));
    String noTagsEnum = Fixtures.text("orders.guard.json").replace(", \"enum\": [\"gift\", \"urgent\"]", "");
    assertTrue(ContractDiff.widens(base, ContractCompiler.compile(noTagsEnum.getBytes(StandardCharsets.UTF_8))));
    String extraField = Fixtures.text("orders.guard.json").replace("\"quantity\": {\"type\": \"integer\"",
        "\"coupon\": {\"type\": \"string\"}, \"quantity\": {\"type\": \"integer\"");
    assertTrue(ContractDiff.widens(base, ContractCompiler.compile(extraField.getBytes(StandardCharsets.UTF_8))));
    String noRequired = Fixtures.text("orders.guard.json").replace("\"required\": [\"sku\", \"quantity\"]", "\"required\": [\"sku\"]");
    assertTrue(ContractDiff.widens(base, ContractCompiler.compile(noRequired.getBytes(StandardCharsets.UTF_8))));
  }

  @Test
  void controlPlaneKeyCannotSignHumanBundles() {
    verifier.accept(human(1, notes(140), List.of(), "alice"));
    SignedEnvelope e = GuardBundle.build(2, GuardBundle.Kind.HUMAN, notes(100), List.of()).sign("cp-1", "control_plane", Keys.CONTROL.getPrivate());
    assertThrows(BundleRefusedException.class, () -> verifier.accept(e));
  }

  @Test
  void autoPromotionMayOnlyTightenAndCannotCarryNewPatches() { // BK-G62, BK-G65
    verifier.accept(human(1, notes(140), List.of(), "alice"));
    SignedEnvelope widen = GuardBundle.build(2, GuardBundle.Kind.AUTO_PROMOTION, notes(500), List.of())
        .sign("cp-1", "control_plane", Keys.CONTROL.getPrivate());
    assertThrows(BundleRefusedException.class, () -> verifier.accept(widen));
    VirtualPatch p = VirtualPatch.compile(Fixtures.resource("patch-note-sqli.json"), notes(100));
    SignedEnvelope withPatch = GuardBundle.build(2, GuardBundle.Kind.AUTO_PROMOTION, notes(100), List.of(p))
        .sign("cp-1", "control_plane", Keys.CONTROL.getPrivate());
    assertThrows(BundleRefusedException.class, () -> verifier.accept(withPatch));
    verifier.accept(GuardBundle.build(2, GuardBundle.Kind.AUTO_PROMOTION, notes(100), List.of())
        .sign("cp-1", "control_plane", Keys.CONTROL.getPrivate()));
  }

  @Test
  void autoDemotionOnlyReturnsToAKnownVersionOrLowersModes() { // BK-G33, BK-G66
    verifier.accept(human(1, Fixtures.orders("monitor"), List.of(), "alice"));
    verifier.accept(human(2, Fixtures.orders(), List.of(), "alice"));
    verifier.accept(GuardBundle.build(3, GuardBundle.Kind.AUTO_DEMOTION, Fixtures.orders("monitor"), List.of())
        .sign("cp-1", "control_plane", Keys.CONTROL.getPrivate()));
    SignedEnvelope unknown = GuardBundle.build(4, GuardBundle.Kind.AUTO_DEMOTION, notes(900), List.of())
        .sign("cp-1", "control_plane", Keys.CONTROL.getPrivate());
    assertThrows(BundleRefusedException.class, () -> verifier.accept(unknown));
  }

  @Test
  void serviceKeepsTheLastValidBundle() { // BK-G90, BK-R
    GuardService s = new GuardService(new RecordingTelemetry(), verifier, null);
    s.installBundle(human(1, notes(140), List.of(), "alice"));
    assertEquals(false, s.installBundle(human(2, notes(500), List.of(), "alice")));
    String note = "{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"" + "a".repeat(200) + "\"}";
    assertEquals(400, s.evaluate(postOrder(note)).status());
  }
}
