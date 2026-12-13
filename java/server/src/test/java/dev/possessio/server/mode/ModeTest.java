// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.mode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Modos por rota (BK-X1..X6), espelhando formal/PossessioFormal/Suite/Gate.lean. */
class ModeTest {
  static final Instant T0 = Instant.ofEpochSecond(1_800_000_000L);

  @Test
  void noConfigurationIsEnforce() { // BK-X1, default_is_enforce
    assertEquals(Mode.ENFORCE, RouteMode.unconfigured().effective(T0));
  }

  @Test
  void monitorNeedsOwnerAndExpiryWithin30Days() { // BK-X4, configValid
    assertThrows(RouteMode.InvalidModeException.class, () -> RouteMode.of(Mode.MONITOR, null, T0, T0.plus(Duration.ofDays(1))));
    assertThrows(RouteMode.InvalidModeException.class, () -> RouteMode.of(Mode.OFF, "team", T0, null));
    assertThrows(RouteMode.InvalidModeException.class, () -> RouteMode.of(Mode.MONITOR, "team", T0, T0.plus(Duration.ofDays(30)).plusSeconds(1)));
    RouteMode ok = RouteMode.of(Mode.MONITOR, "team", T0, T0.plus(Duration.ofDays(30)));
    assertEquals(Mode.MONITOR, ok.effective(T0));
    assertEquals("MODE_OWNER", assertThrows(RouteMode.InvalidModeException.class,
        () -> RouteMode.of(Mode.MONITOR, " ", T0, T0.plusSeconds(1))).code());
  }

  @Test
  void enforceNeedsNothing() {
    assertEquals(Mode.ENFORCE, RouteMode.of(Mode.ENFORCE, null, null, null).effective(T0));
  }

  @Test
  void expiredRelaxedModeIsEnforce() { // relaxed_mode_expires
    RouteMode m = RouteMode.of(Mode.MONITOR, "team", T0, T0.plus(Duration.ofDays(14)));
    assertEquals(Mode.MONITOR, m.effective(T0.plus(Duration.ofDays(14)).minusSeconds(1)));
    assertEquals(Mode.ENFORCE, m.effective(T0.plus(Duration.ofDays(14))));
  }

  @Test
  void alarmsSevenDaysAndOneDayBefore() { // BK-X4
    RouteMode m = RouteMode.of(Mode.OFF, "team", T0, T0.plus(Duration.ofDays(20)));
    assertEquals(Optional.empty(), m.alarm(T0));
    assertEquals(Optional.of(RouteMode.Alarm.EXPIRES_IN_7_DAYS), m.alarm(T0.plus(Duration.ofDays(13))));
    assertEquals(Optional.of(RouteMode.Alarm.EXPIRES_IN_1_DAY), m.alarm(T0.plus(Duration.ofDays(19)).plusSeconds(1)));
    assertEquals(Optional.of(RouteMode.Alarm.EXPIRED), m.alarm(T0.plus(Duration.ofDays(20))));
    assertEquals(Optional.empty(), RouteMode.unconfigured().alarm(T0));
  }

  @Test
  void antiDowngradeInEveryMode() { // anti_downgrade_every_mode
    for (Mode m : Mode.values()) {
      for (boolean deps : new boolean[] {true, false}) {
        assertEquals(ModeRule.Verdict.DENY, ModeRule.decide(m, true, false, deps), m + " deps=" + deps);
      }
    }
  }

  @Test
  void enforceAllowsOnlyProvenWithDependencies() { // enforce_allows_only_proven, fail_closed_enforce
    assertEquals(ModeRule.Verdict.ALLOW, ModeRule.decide(Mode.ENFORCE, true, true, true));
    assertEquals(ModeRule.Verdict.ALLOW, ModeRule.decide(Mode.ENFORCE, false, true, true));
    assertEquals(ModeRule.Verdict.DENY, ModeRule.decide(Mode.ENFORCE, false, false, true));
    assertEquals(ModeRule.Verdict.UNAVAILABLE, ModeRule.decide(Mode.ENFORCE, false, true, false));
    assertEquals(ModeRule.Verdict.UNAVAILABLE, ModeRule.decide(Mode.ENFORCE, false, false, false));
  }

  @Test
  void monitorFailsClosedOnlyWhenBound() { // fail_closed_monitor_when_bound
    assertEquals(ModeRule.Verdict.ALLOW, ModeRule.decide(Mode.MONITOR, false, false, false));
    assertEquals(ModeRule.Verdict.ALLOW, ModeRule.decide(Mode.MONITOR, false, false, true));
    assertEquals(ModeRule.Verdict.UNAVAILABLE, ModeRule.decide(Mode.MONITOR, true, true, false));
    assertEquals(ModeRule.Verdict.ALLOW, ModeRule.decide(Mode.OFF, false, false, false));
  }

  @Test
  void wireNamesOnly() { // BK-X6: nada vira modo mais fraco por engano
    assertEquals(Mode.MONITOR, Mode.fromWire("monitor"));
    assertThrows(IllegalArgumentException.class, () -> Mode.fromWire("MONITOR"));
    assertThrows(IllegalArgumentException.class, () -> Mode.fromWire("audit"));
    assertTrue(Mode.ENFORCE.wire().equals("enforce"));
  }
}
