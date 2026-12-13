// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static dev.possessio.updater.Fixtures.SIGNER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ConfigTest {
  static final ChannelSource CHANNEL =
      new ChannelSource(ChannelSource.Kind.SIGNED_CHANNEL, URI.create("https://releases.example.com/possessio/index.json"));

  static UpdaterConfig defaults() {
    return UpdaterConfig.defaults("production", CHANNEL, SIGNER, Set.of("possessio"));
  }

  static UpdaterConfig with(Duration observation, Set<String> ns, Duration ttl) {
    UpdaterConfig d = defaults();
    return new UpdaterConfig(d.environment(), d.channel(), d.expectedSigner(), d.interval(), d.plan(),
        d.thresholds(), observation, d.brake(), d.freezes(), d.onFreeze(), ns, ttl, d.badAfterFailures());
  }

  @Test
  void defaultsFollowTheSpec() {
    UpdaterConfig c = defaults();
    assertEquals(Duration.ofDays(7), c.interval()); // BK-U10
    assertEquals(List.of(1, 5, 25, 50, 100), c.plan().steps().stream().map(CanaryPlan.Step::percent).toList()); // BK-U30
    assertEquals(Duration.ofMinutes(30), c.plan().steps().get(1).minDuration());
    assertEquals(Duration.ofHours(2), c.plan().steps().get(2).minDuration());
    assertEquals(Duration.ofHours(48), c.observation()); // BK-U40
    assertEquals(Brake.none(), c.brake()); // BK-U33: produção automática por padrão
  }

  @Test
  void observationStaysWithin24To72Hours() {
    assertThrows(IllegalArgumentException.class, () -> with(Duration.ofHours(12), Set.of("possessio"), Duration.ofMinutes(15)));
    assertThrows(IllegalArgumentException.class, () -> with(Duration.ofHours(96), Set.of("possessio"), Duration.ofMinutes(15)));
  }

  // BK-U50: só os namespaces da suíte e credencial curta.
  @Test
  void leastPrivilege() {
    for (String ns : new String[] {"*", "kube-system", "default", ""})
      assertThrows(IllegalArgumentException.class, () -> with(Duration.ofHours(48), Set.of(ns), Duration.ofMinutes(15)), ns);
    assertThrows(IllegalArgumentException.class, () -> with(Duration.ofHours(48), Set.of(), Duration.ofMinutes(15)));
    assertThrows(IllegalArgumentException.class, () -> with(Duration.ofHours(48), Set.of("possessio"), Duration.ofHours(8)));
  }

  // BK-U51: só puxa de canal assinado ou espelho, por https ou oci.
  @Test
  void channelIsPullOnly() {
    new ChannelSource(ChannelSource.Kind.MIRROR, URI.create("oci://registry.internal.example.com/possessio"));
    for (String u : new String[] {"http://releases.example.com/i.json", "file:///tmp/index.json", "https://user:pw@releases.example.com/"})
      assertThrows(IllegalArgumentException.class, () -> new ChannelSource(ChannelSource.Kind.SIGNED_CHANNEL, URI.create(u)), u);
  }

  @Test
  void brakeWaitsAtItsStepAndLiftsAfterCleanCycles() {
    assertFalse(Brake.none().needsApproval(25, 0));
    assertTrue(Brake.at(25).needsApproval(25, 99));
    assertFalse(Brake.at(25).needsApproval(5, 0));
    Brake lifting = Brake.at(25, 3);
    assertTrue(lifting.needsApproval(25, 2));
    assertFalse(lifting.needsApproval(25, 3));
  }

  @Test
  void canaryPlanMustRiseToHundred() {
    assertThrows(IllegalArgumentException.class, () -> new CanaryPlan(List.of(new CanaryPlan.Step(100, Duration.ofMinutes(1)))));
    assertThrows(IllegalArgumentException.class, () -> new CanaryPlan(List.of(
        new CanaryPlan.Step(5, Duration.ofMinutes(1)), new CanaryPlan.Step(1, Duration.ofMinutes(1)), new CanaryPlan.Step(100, Duration.ofMinutes(1)))));
    assertThrows(IllegalArgumentException.class, () -> new CanaryPlan(List.of(
        new CanaryPlan.Step(1, Duration.ofMinutes(1)), new CanaryPlan.Step(50, Duration.ofMinutes(1)))));
  }

  @Test
  void lockRequiresDigests() {
    assertThrows(IllegalArgumentException.class,
        () -> new Component("possessio-gate", "1.0.0", "latest", SIGNER, Fixtures.sha('f')));
  }

  // BK-U44: linha JSON para o SIEM com escape de controle.
  @Test
  void auditEventIsJsonLine() {
    AuditEvent e = new AuditEvent(Instant.parse("2026-01-05T03:00:00Z"), "production",
        AuditEvent.Action.ROLLBACK, "1.5.0", "5xx \"alto\"\nlinha");
    assertEquals(
        "{\"at\":\"2026-01-05T03:00:00Z\",\"component\":\"possessio-updater\",\"environment\":\"production\","
            + "\"action\":\"rollback\",\"version\":\"1.5.0\",\"detail\":\"5xx \\\"alto\\\"\\nlinha\"}",
        e.toJson());
  }
}
