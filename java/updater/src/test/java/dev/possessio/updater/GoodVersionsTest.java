// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static dev.possessio.updater.Fixtures.lock;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class GoodVersionsTest {
  static Version v(String s) {
    return Version.parse(s);
  }

  @Test
  void keepsOnlyThreeNewest() {
    GoodVersions g = new GoodVersions(lock("1.0.0"));
    g.add(lock("1.1.0"));
    g.add(lock("1.2.0"));
    g.add(lock("1.3.0"));
    assertEquals(List.of(v("1.3.0"), v("1.2.0"), v("1.1.0")), g.versions());
  }

  @Test
  void rollbackTargetIsNewestBelowAndNeverBelowNMinus2() {
    GoodVersions g = new GoodVersions(lock("1.0.0"));
    g.add(lock("1.1.0"));
    g.add(lock("1.2.0"));
    g.add(lock("1.3.0"));
    assertEquals(v("1.2.0"), g.rollbackTarget(v("1.3.0")).orElseThrow().version());
    g.revoke(v("1.2.0"));
    g.revoke(v("1.1.0"));
    // 1.0.0 saiu da lista ao chegar a 1.3.0: abaixo de N-2 não é alvo (BK-U42).
    assertTrue(g.rollbackTarget(v("1.3.0")).isEmpty());
  }

  // Critério 4 (BK-U42): versão com CVE crítica nova não é alvo e não volta.
  @Test
  void revokedVersionLeavesAndCannotReturn() {
    GoodVersions g = new GoodVersions(lock("1.0.0"));
    g.add(lock("1.1.0"));
    assertTrue(g.revoke(v("1.0.0")));
    assertTrue(g.rollbackTarget(v("1.1.0")).isEmpty());
    assertThrows(IllegalArgumentException.class, () -> g.add(lock("1.0.0")));
  }
}
