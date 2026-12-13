// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.updater.PatchDeadline.Exposure;
import dev.possessio.updater.PatchDeadline.Tier;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Prazos de correção na borda (BK-EX50, BK-EX51). */
class PatchDeadlineTest {
  static final Instant PUB = Instant.parse("2026-11-20T00:00:00Z");
  static final Exposure HTTP_EXPLOITED = new Exposure(true, true, true);
  static final Exposure HANDSHAKE_EXPLOITED = new Exposure(true, true, false);
  static final Exposure INTERNAL = new Exposure(false, false, false);

  static PatchDeadline of(Severity s, Exposure e) {
    return PatchDeadline.of(new Cve("CVE-2026-0001", s), e, Optional.of(PUB), Optional.empty());
  }

  @Test
  void criticalExploitableAtTheEdgeIs72HoursWithVirtualPatchIn24() {
    PatchDeadline d = of(Severity.CRITICAL, HTTP_EXPLOITED);
    assertEquals(Tier.CRITICAL_EXPLOITABLE, d.tier());
    assertEquals(Optional.of(PUB.plus(Duration.ofHours(72))), d.patchBy());
    assertEquals(Optional.of(PUB.plus(Duration.ofHours(24))), d.virtualPatchBy());
  }

  @Test
  void failureBeforeHttpHasNoVirtualPatch() {
    // Ex.: BoringSSL no handshake ou framing HTTP/2 no Envoy: só o binário ou desligar o recurso (BK-EX53).
    PatchDeadline d = of(Severity.CRITICAL, HANDSHAKE_EXPLOITED);
    assertEquals(Tier.CRITICAL_EXPLOITABLE, d.tier());
    assertEquals(Optional.empty(), d.virtualPatchBy());
  }

  @Test
  void otherTiers() {
    assertEquals(Tier.CRITICAL, of(Severity.CRITICAL, INTERNAL).tier());
    assertEquals(Optional.of(PUB.plus(Duration.ofDays(7))), of(Severity.CRITICAL, INTERNAL).patchBy());
    assertEquals(Optional.of(PUB.plus(Duration.ofDays(7))), of(Severity.CRITICAL, new Exposure(true, false, false)).patchBy());
    assertEquals(Optional.of(PUB.plus(Duration.ofDays(7))), of(Severity.HIGH, INTERNAL).patchBy());
    assertEquals(Optional.of(PUB.plus(Duration.ofDays(7))), of(Severity.HIGH, HTTP_EXPLOITED).patchBy());
    assertEquals(Optional.of(PUB.plus(Duration.ofHours(24))), of(Severity.HIGH, HTTP_EXPLOITED).virtualPatchBy());
    assertEquals(Optional.empty(), of(Severity.HIGH, INTERNAL).virtualPatchBy());
    assertEquals(Optional.of(PUB.plus(Duration.ofDays(30))), of(Severity.MEDIUM, HTTP_EXPLOITED).patchBy());
    assertEquals(Optional.empty(), of(Severity.MEDIUM, HTTP_EXPLOITED).virtualPatchBy());
    PatchDeadline low = of(Severity.LOW, HTTP_EXPLOITED);
    assertEquals(Tier.LOW, low.tier());
    assertEquals(Optional.empty(), low.patchBy()); // próximo ciclo
    assertFalse(low.overdue(PUB.plus(Duration.ofDays(365))));
  }

  @Test
  void clockStartsAtTheEarliestOfDisclosureAndNotice() {
    Instant notice = PUB.minus(Duration.ofDays(3));
    PatchDeadline d = PatchDeadline.of(new Cve("CVE-2026-0001", Severity.CRITICAL), HTTP_EXPLOITED,
        Optional.of(PUB), Optional.of(notice));
    assertEquals(notice, d.clockStart());
    assertEquals(Optional.of(notice.plus(Duration.ofHours(72))), d.patchBy());
    assertTrue(d.overdue(notice.plus(Duration.ofHours(72))));
    assertFalse(d.overdue(notice.plus(Duration.ofHours(71))));
    assertThrows(IllegalArgumentException.class,
        () -> PatchDeadline.of(new Cve("CVE-2026-0001", Severity.LOW), INTERNAL, Optional.empty(), Optional.empty()));
  }

  @Test
  void httpReachableImpliesEdgeReachable() {
    assertThrows(IllegalArgumentException.class, () -> new Exposure(true, false, true));
  }
}
