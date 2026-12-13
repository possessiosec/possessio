// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import static org.junit.jupiter.api.Assertions.*;

import dev.possessio.keycloak.BindingClient.Status;
import org.junit.jupiter.api.Test;

/** BK-I21: registrado → completo; desconhecido → só matrícula (se permitido); revogado ou de outro → recusa. */
class DeviceBindingPolicyTest {
  @Test
  void registeredGetsFullScope() {
    assertEquals(DeviceBindingPolicy.Outcome.FULL, DeviceBindingPolicy.decide(Status.REGISTERED, true));
    assertEquals(DeviceBindingPolicy.Outcome.FULL, DeviceBindingPolicy.decide(Status.REGISTERED, false));
  }

  @Test
  void unregisteredGetsEnrollmentOnlyWhenAllowed() {
    assertEquals(DeviceBindingPolicy.Outcome.ENROLL_ONLY, DeviceBindingPolicy.decide(Status.UNREGISTERED, true));
    assertEquals(DeviceBindingPolicy.Outcome.REFUSE, DeviceBindingPolicy.decide(Status.UNREGISTERED, false));
  }

  @Test
  void revokedAndMismatchAreAlwaysRefused() {
    for (boolean allow : new boolean[] {true, false}) {
      assertEquals(DeviceBindingPolicy.Outcome.REFUSE, DeviceBindingPolicy.decide(Status.REVOKED, allow));
      assertEquals(DeviceBindingPolicy.Outcome.REFUSE, DeviceBindingPolicy.decide(Status.MISMATCH, allow));
    }
  }

  @Test
  void neverFullForAnythingButRegistered() {
    for (Status s : Status.values()) {
      for (boolean allow : new boolean[] {true, false}) {
        if (s != Status.REGISTERED) assertNotEquals(DeviceBindingPolicy.Outcome.FULL, DeviceBindingPolicy.decide(s, allow));
      }
    }
  }

  @Test
  void scopeOfEnrollmentOnlyReplacesEverything() {
    assertEquals("enroll", DeviceBindingPolicy.restrictScope("openid profile accounts", "enroll"));
    assertEquals("enroll", DeviceBindingPolicy.restrictScope(null, "enroll"));
    assertEquals("device-enroll", DeviceBindingPolicy.restrictScope("openid", "device-enroll"));
  }
}
