// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import dev.possessio.server.Json;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/** Quais eventos do Keycloak encerram confiança (BK-I40) e o formato dos corpos nos dois sentidos (BK-I44, BK-I45). */
public final class RevocationEvents {
  private RevocationEvents() {}

  public static final String LOGOUT = "logout";
  public static final String USER_DISABLED = "user_disabled";
  public static final String USER_DELETED = "user_deleted";
  public static final String CREDENTIAL_REMOVED = "credential_removed";
  public static final String PASSWORD_CHANGED = "password_changed";

  /** Evento de usuário ({@code EventType.name()}). Eventos de erro nunca saem. */
  public static Optional<String> fromUserEvent(String type) {
    if (type == null) return Optional.empty();
    return Optional.ofNullable(switch (type) {
      case "LOGOUT" -> LOGOUT;
      case "UPDATE_PASSWORD", "UPDATE_CREDENTIAL" -> PASSWORD_CHANGED;
      case "REMOVE_CREDENTIAL", "REMOVE_TOTP" -> CREDENTIAL_REMOVED;
      case "DELETE_ACCOUNT" -> USER_DELETED;
      default -> null;
    });
  }

  /**
   * Evento administrativo.
   *
   * @param resourceType {@code ResourceType.name()}
   * @param operation {@code OperationType.name()}
   * @param path {@code resourcePath} (ex.: {@code users/<id>/credentials/<id>})
   * @param representation JSON da representação, quando o realm grava (necessário para ver {@code enabled=false})
   */
  public static Optional<String> fromAdminEvent(String resourceType, String operation, String path, String representation) {
    if (!"USER".equals(resourceType) || path == null || !path.startsWith("users/")) return Optional.empty();
    String[] seg = path.split("/");
    if (seg.length < 2 || seg[1].isEmpty()) return Optional.empty();
    if (seg.length == 2) {
      if ("DELETE".equals(operation)) return Optional.of(USER_DELETED);
      if ("UPDATE".equals(operation) && disabled(representation)) return Optional.of(USER_DISABLED);
      return Optional.empty();
    }
    String sub = seg[2];
    if ("DELETE".equals(operation) && "credentials".equals(sub)) return Optional.of(CREDENTIAL_REMOVED);
    if ("ACTION".equals(operation) && "reset-password".equals(sub)) return Optional.of(PASSWORD_CHANGED);
    if ("ACTION".equals(operation) && "logout".equals(sub)) return Optional.of(LOGOUT);
    if ("UPDATE".equals(operation) && "reset-password".equals(sub)) return Optional.of(PASSWORD_CHANGED);
    return Optional.empty();
  }

  private static boolean disabled(String representation) {
    if (representation == null) return false;
    try {
      return Boolean.FALSE.equals(Json.parseObject(representation).get("enabled"));
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  public static Optional<String> userIdFromPath(String path) {
    if (path == null || !path.startsWith("users/")) return Optional.empty();
    String[] seg = path.split("/");
    return seg.length >= 2 && !seg[1].isEmpty() ? Optional.of(seg[1]) : Optional.empty();
  }

  /** Corpo de saída: só identificadores (BK-I44). */
  public static String body(String event, String eventId, String realm, String subject, Instant at) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("event", event);
    m.put("event_id", eventId);
    m.put("realm", realm);
    m.put("sub", subject);
    m.put("at", at.getEpochSecond());
    return JsonWriter.object(m);
  }

  /** Corpo recebido do cadastro (BK-I45). */
  public record DeviceRevoked(String eventId, String subject, String jkt, String deviceId) {}

  /** @throws IllegalArgumentException se o corpo não for exatamente um {@code device_revoked} bem formado */
  public static DeviceRevoked parseDeviceRevoked(String body) {
    Map<String, Object> m = Json.parseObject(body);
    if (!"device_revoked".equals(m.get("event"))) throw new IllegalArgumentException("event");
    return new DeviceRevoked(id(m, "event_id"), id(m, "sub"), id(m, "jkt"), id(m, "device_id"));
  }

  private static String id(Map<String, Object> m, String k) {
    if (!(m.get(k) instanceof String s) || s.isEmpty() || s.length() > 256) throw new IllegalArgumentException(k);
    return s;
  }
}
