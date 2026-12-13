// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Bundle do sync do plano de controle como artefato do canário (S-0012, control-plane-sync §7). */
class BundleRolloutTest {
  static final Instant T0 = Fixtures.T0;
  static final String ENVELOPE = "{\"payload\":\"eyJ2IjoxfQ\",\"signatures\":[{\"protected\":\"e30\",\"signature\":\"AA\"}]}";

  static final class World implements Ports.BundleVerifier, Ports.BundlePublisher, Ports.Metrics, Ports.Incidents, Ports.Audit, Ports.Pager {
    Ports.BundleVerdict verdict = new Ports.BundleVerdict(true, "", 8, "digest-8", false, false);
    final List<String> published = new ArrayList<>();
    final List<AuditEvent> audit = new ArrayList<>();
    final List<Incident> incidents = new ArrayList<>();
    final List<String> pages = new ArrayList<>();
    MetricWindow green = Fixtures.window(10_000, 0.001);
    MetricWindow blue = Fixtures.window(10_000, 0.001);
    int verified;

    @Override
    public Ports.BundleVerdict verify(String envelope) {
      verified++;
      return verdict;
    }

    @Override
    public void publish(String envelope, long version, int percent) { published.add(version + "@" + percent); }

    @Override
    public void hold(long version) { published.add(version + "@hold"); }

    @Override
    public List<MetricWindow> window(Ports.Stack stack, Instant from, Instant to) { return List.of(stack == Ports.Stack.GREEN ? green : blue); }

    @Override
    public void open(Incident incident) { incidents.add(incident); }

    @Override
    public void record(AuditEvent event) { audit.add(event); }

    @Override
    public void page(String environment, String reason) { pages.add(reason); }

    List<AuditEvent.Action> actions() { return audit.stream().map(AuditEvent::action).toList(); }
  }

  World w = new World();

  BundleRollout rollout() {
    return new BundleRollout("prod", Version.parse("1.4.0"), 7, CanaryPlan.defaults(), Thresholds.defaults(), w, w, w, w, w, w);
  }

  @Test
  void bundleWalksTheCanaryAndPromotes() {
    BundleRollout r = rollout();
    assertEquals(BundleRollout.Phase.CANARY, r.offer(ENVELOPE, T0));
    assertEquals(List.of("8@1"), w.published);
    Instant t = T0;
    for (int i = 0; i < 10 && r.phase() == BundleRollout.Phase.CANARY; i++) {
      t = t.plus(Duration.ofHours(2));
      r.tick(t);
    }
    assertEquals(BundleRollout.Phase.IDLE, r.phase());
    assertEquals(List.of("8@1", "8@5", "8@25", "8@50", "8@100"), w.published);
    assertEquals(8, r.published());
    assertTrue(w.actions().contains(AuditEvent.Action.BUNDLE_PROMOTE), w.actions().toString());
  }

  @Test
  void regressionHaltsAndPagesForASignedForwardFix() {
    BundleRollout r = rollout();
    r.offer(ENVELOPE, T0);
    r.tick(T0.plus(Duration.ofMinutes(31)));
    w.green = Fixtures.window(10_000, 0.2);
    r.tick(T0.plus(Duration.ofMinutes(62)));
    assertEquals(BundleRollout.Phase.HELD, r.phase());
    assertEquals(List.of("8@1", "8@5", "8@hold"), w.published);
    assertEquals(1, w.incidents.size());
    assertTrue(w.incidents.get(0).reason().contains("bundle v8"), w.incidents.get(0).reason());
    // a volta não é republicar o v7: os gates recusam versão menor (BK-R12); é preciso assinar um v9
    assertTrue(w.pages.get(0).contains("v9"), w.pages.toString());
    assertEquals(7, r.published());
  }

  @Test
  void refusedOrOldOrTrustChangingBundleNeverPublishes() {
    BundleRollout r = rollout();
    w.verdict = new Ports.BundleVerdict(false, "bundle.UNTRUSTED", 0, "", false, false);
    assertEquals(BundleRollout.Phase.IDLE, r.offer(ENVELOPE, T0));
    w.verdict = new Ports.BundleVerdict(true, "", 7, "digest-7", false, false);
    assertEquals(BundleRollout.Phase.IDLE, r.offer(ENVELOPE, T0));
    // CA de aparelho ou JWKS novos: nunca num ciclo automático (BK-U12)
    w.verdict = new Ports.BundleVerdict(true, "", 9, "digest-9", true, true);
    assertEquals(BundleRollout.Phase.IDLE, r.offer(ENVELOPE, T0));
    assertTrue(w.published.isEmpty(), w.published.toString());
    assertEquals(List.of(AuditEvent.Action.BUNDLE_DISCARD, AuditEvent.Action.BUNDLE_DISCARD, AuditEvent.Action.REFUSE_AUTOMATIC), w.actions());
  }

  @Test
  void neverCarriesBinariesOrOversizedPayloads() {
    BundleRollout r = rollout();
    assertEquals(BundleRollout.Phase.IDLE, r.offer("\u007fELF\u0002\u0001\u0001", T0));
    assertEquals(BundleRollout.Phase.IDLE, r.offer("{\"payload\":\"" + "A".repeat(1 << 20) + "\",\"signatures\":[]}", T0));
    assertEquals(0, w.verified, "nem chega ao verificador");
    assertTrue(w.published.isEmpty());
  }

  @Test
  void oneCycleAtATimeAndLooseningIsAudited() {
    BundleRollout r = rollout();
    w.verdict = new Ports.BundleVerdict(true, "", 8, "digest-8", true, false);
    r.offer(ENVELOPE, T0);
    w.verdict = new Ports.BundleVerdict(true, "", 9, "digest-9", false, false);
    assertEquals(BundleRollout.Phase.CANARY, r.offer(ENVELOPE, T0.plus(Duration.ofMinutes(5))));
    assertEquals(List.of("8@1"), w.published, "o v9 espera o v8 terminar");
    AuditEvent first = w.audit.get(0);
    assertTrue(first.detail().contains("loosening"), first.detail());
    assertFalse(w.audit.stream().anyMatch(e -> e.detail().contains("eyJ")), "o envelope não vai para a auditoria");
  }
}
