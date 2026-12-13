// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import org.junit.jupiter.api.Test;

class ConfigTest {
  static final LocalDate TODAY = LocalDate.of(2026, 11, 28);

  @Test
  void routeWithoutModeIsEnforce() {
    // BK-X1: sem configuração, o modo é enforce.
    Config.Route r = Config.Route.fromMap(java.util.Map.of("host", "api.example.com", "path", "/"), TODAY);
    assertEquals(Config.Mode.ENFORCE, r.mode());
  }

  @Test
  void monitorWithoutOwnerOrExpiryIsRefused() {
    // BK-X4 e BK-L33: monitor e off exigem responsável e expiração.
    var noOwner = java.util.Map.<String, Object>of("host", "api.example.com", "mode", "monitor", "expires", "2026-12-12");
    var noExpiry = java.util.Map.<String, Object>of("host", "api.example.com", "mode", "off", "owner", "team-api");
    assertThrows(Config.ConfigException.class, () -> Config.Route.fromMap(noOwner, TODAY));
    assertThrows(Config.ConfigException.class, () -> Config.Route.fromMap(noExpiry, TODAY));
  }

  @Test
  void monitorExpiryBeyondThirtyDaysIsRefused() {
    var m = java.util.Map.<String, Object>of("host", "api.example.com", "mode", "monitor", "owner", "team-api", "expires", "2026-12-29");
    assertThrows(Config.ConfigException.class, () -> Config.Route.fromMap(m, TODAY));
    var ok = java.util.Map.<String, Object>of("host", "api.example.com", "mode", "monitor", "owner", "team-api", "expires", "2026-12-28");
    assertEquals(30, Config.Route.fromMap(ok, TODAY).daysToExpiry(TODAY));
  }

  @Test
  void expiredMonitorIsReadAsEnforce() {
    // BK-X4: monitor expirado vira enforce.
    var m = java.util.Map.<String, Object>of("host", "api.example.com", "mode", "monitor", "owner", "team-api", "expires", "2026-11-20");
    Config.Route r = Config.Route.fromMap(m, TODAY);
    assertEquals(Config.Mode.MONITOR, r.declaredMode());
    assertEquals(Config.Mode.ENFORCE, r.mode());
    assertTrue(r.expired(TODAY));
  }

  @Test
  void unknownModeIsRefused() {
    var m = java.util.Map.<String, Object>of("host", "api.example.com", "mode", "allow");
    assertThrows(Config.ConfigException.class, () -> Config.Route.fromMap(m, TODAY));
  }
}
