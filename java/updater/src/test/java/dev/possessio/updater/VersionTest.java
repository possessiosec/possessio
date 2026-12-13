// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class VersionTest {
  @Test
  void ordersNumerically() {
    assertTrue(Version.parse("1.10.0").isAfter(Version.parse("1.9.9")));
    assertTrue(Version.parse("2.0.0").isAfter(Version.parse("1.99.99")));
    assertEquals("1.2.3", Version.parse("1.2.3").toString());
  }

  @Test
  void stableChannelHasNoPreReleaseOrLeadingZero() {
    for (String bad : new String[] {"1.2", "1.2.3-rc.1", "01.2.3", "1.2.3+build", "v1.2.3", " 1.2.3"})
      assertThrows(IllegalArgumentException.class, () -> Version.parse(bad), bad);
  }
}
