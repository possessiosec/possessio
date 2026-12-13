// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import static dev.possessio.keycloak.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import dev.possessio.server.Json;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** BK-I40, BK-I44: só os eventos que encerram confiança saem, sem dado pessoal nem credencial. */
class RevocationEventsTest {
  @Test
  void userEventsThatMatter() {
    assertEquals(Optional.of("logout"), RevocationEvents.fromUserEvent("LOGOUT"));
    assertEquals(Optional.of("password_changed"), RevocationEvents.fromUserEvent("UPDATE_PASSWORD"));
    assertEquals(Optional.of("credential_removed"), RevocationEvents.fromUserEvent("REMOVE_CREDENTIAL"));
    assertEquals(Optional.of("credential_removed"), RevocationEvents.fromUserEvent("REMOVE_TOTP"));
    assertEquals(Optional.of("user_deleted"), RevocationEvents.fromUserEvent("DELETE_ACCOUNT"));
    assertEquals(Optional.empty(), RevocationEvents.fromUserEvent("LOGIN"));
    assertEquals(Optional.empty(), RevocationEvents.fromUserEvent("LOGOUT_ERROR"));
    assertEquals(Optional.empty(), RevocationEvents.fromUserEvent("CODE_TO_TOKEN"));
    assertEquals(Optional.empty(), RevocationEvents.fromUserEvent(null));
  }

  @Test
  void adminEventsThatMatter() {
    assertEquals(Optional.of("user_disabled"),
        RevocationEvents.fromAdminEvent("USER", "UPDATE", "users/u-1", "{\"id\":\"u-1\",\"enabled\":false}"));
    assertEquals(Optional.empty(),
        RevocationEvents.fromAdminEvent("USER", "UPDATE", "users/u-1", "{\"id\":\"u-1\",\"enabled\":true}"));
    assertEquals(Optional.empty(), RevocationEvents.fromAdminEvent("USER", "UPDATE", "users/u-1", null));
    assertEquals(Optional.of("user_deleted"), RevocationEvents.fromAdminEvent("USER", "DELETE", "users/u-1", null));
    assertEquals(Optional.of("credential_removed"),
        RevocationEvents.fromAdminEvent("USER", "DELETE", "users/u-1/credentials/c-1", null));
    assertEquals(Optional.of("password_changed"),
        RevocationEvents.fromAdminEvent("USER", "ACTION", "users/u-1/reset-password", null));
    assertEquals(Optional.of("logout"), RevocationEvents.fromAdminEvent("USER", "ACTION", "users/u-1/logout", null));
    assertEquals(Optional.empty(), RevocationEvents.fromAdminEvent("CLIENT", "DELETE", "clients/c", null));
    assertEquals(Optional.empty(), RevocationEvents.fromAdminEvent("USER", "CREATE", "users/u-1", "{}"));
  }

  @Test
  void subjectFromAdminPath() {
    assertEquals(Optional.of("u-1"), RevocationEvents.userIdFromPath("users/u-1/credentials/c"));
    assertEquals(Optional.of("u-1"), RevocationEvents.userIdFromPath("users/u-1"));
    assertEquals(Optional.empty(), RevocationEvents.userIdFromPath("clients/x"));
    assertEquals(Optional.empty(), RevocationEvents.userIdFromPath(null));
  }

  @Test
  void bodyCarriesOnlyIdentifiers() {
    String body = RevocationEvents.body("logout", "e-1", "apps", "u-1", NOW);
    assertEquals(Map.of("event", "logout", "event_id", "e-1", "realm", "apps", "sub", "u-1", "at", NOW.getEpochSecond()),
        Json.parseObject(body));
  }

  @Test
  void parsesDeviceRevoked() {
    RevocationEvents.DeviceRevoked r = RevocationEvents.parseDeviceRevoked(
        "{\"event\":\"device_revoked\",\"event_id\":\"e\",\"sub\":\"u\",\"jkt\":\"j\",\"device_id\":\"d\"}");
    assertEquals(new RevocationEvents.DeviceRevoked("e", "u", "j", "d"), r);
  }

  @Test
  void refusesMalformedDeviceRevoked() {
    for (String b : new String[] {
        "", "[]", "{\"event\":\"device_revoked\"}",
        "{\"event\":\"other\",\"event_id\":\"e\",\"sub\":\"u\",\"jkt\":\"j\",\"device_id\":\"d\"}",
        "{\"event\":\"device_revoked\",\"event_id\":\"e\",\"sub\":\"\",\"jkt\":\"j\",\"device_id\":\"d\"}",
        "{\"event\":\"device_revoked\",\"event_id\":\"e\",\"sub\":\"u\",\"jkt\":1,\"device_id\":\"d\"}",
        "{\"event\":\"device_revoked\",\"event_id\":\"" + "e".repeat(300) + "\",\"sub\":\"u\",\"jkt\":\"j\",\"device_id\":\"d\"}"}) {
      assertThrows(IllegalArgumentException.class, () -> RevocationEvents.parseDeviceRevoked(b), b);
    }
  }
}
