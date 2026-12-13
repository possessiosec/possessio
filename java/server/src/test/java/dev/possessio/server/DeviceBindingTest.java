// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class DeviceBindingTest {
  static final DeviceRecord ACTIVE = new DeviceRecord("d1", "user-1", Set.of("jkt-a", "jkt-b"), Optional.of("x5t-1"), true);

  static DeviceBindingException.Reason reason(Executable e) {
    return assertThrows(DeviceBindingException.class, e).reason();
  }

  @Test
  void registeredKeyOfTheSameUserPasses() throws Exception {
    assertEquals("d1", DeviceBinding.check(Optional.of(ACTIVE), "user-1", "jkt-b", null).deviceId());
  }

  @Test
  void unknownDeviceIsRefused() {
    assertEquals(DeviceBindingException.Reason.UNKNOWN_DEVICE,
        reason(() -> DeviceBinding.check(Optional.empty(), "user-1", "jkt-a", null)));
  }

  @Test
  void revokedDeviceIsRefused() {
    DeviceRecord revoked = new DeviceRecord("d1", "user-1", Set.of("jkt-a"), Optional.empty(), false);
    assertEquals(DeviceBindingException.Reason.REVOKED,
        reason(() -> DeviceBinding.check(Optional.of(revoked), "user-1", "jkt-a", null)));
  }

  @Test
  void deviceOfAnotherUserIsRefused() {
    assertEquals(DeviceBindingException.Reason.USER_MISMATCH,
        reason(() -> DeviceBinding.check(Optional.of(ACTIVE), "user-2", "jkt-a", null)));
  }

  @Test
  void keyNotRegisteredForTheDeviceIsRefused() {
    assertEquals(DeviceBindingException.Reason.KEY_NOT_REGISTERED,
        reason(() -> DeviceBinding.check(Optional.of(ACTIVE), "user-1", "jkt-z", null)));
  }

  @Test
  void proofIsMandatory() {
    assertEquals(DeviceBindingException.Reason.KEY_NOT_REGISTERED,
        reason(() -> DeviceBinding.check(Optional.of(ACTIVE), "user-1", null, null)));
  }

  @Test
  void certificateIsOptionalButMustMatchWhenPresented() throws Exception {
    DeviceBinding.check(Optional.of(ACTIVE), "user-1", "jkt-a", "x5t-1");
    assertEquals(DeviceBindingException.Reason.CERTIFICATE_MISMATCH,
        reason(() -> DeviceBinding.check(Optional.of(ACTIVE), "user-1", "jkt-a", "x5t-other")));
    DeviceRecord noCert = new DeviceRecord("d2", "user-1", Set.of("jkt-a"), Optional.empty(), true);
    assertEquals(DeviceBindingException.Reason.CERTIFICATE_MISMATCH,
        reason(() -> DeviceBinding.check(Optional.of(noCert), "user-1", "jkt-a", "x5t-1")));
  }
}
