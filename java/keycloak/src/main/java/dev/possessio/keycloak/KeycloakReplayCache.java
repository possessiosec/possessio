// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import dev.possessio.server.ReplayCache;
import java.time.Duration;
import org.keycloak.models.KeycloakSession;

/** {@link ReplayCache} sobre os objetos de uso único do Keycloak, compartilhados no cluster. */
final class KeycloakReplayCache implements ReplayCache {
  private final KeycloakSession session;

  KeycloakReplayCache(KeycloakSession session) { this.session = session; }

  @Override
  public boolean firstSeen(String scope, String id, Duration ttl) {
    return session.singleUseObjects().putIfAbsent("possessio:" + scope + ":" + id, Math.max(1, ttl.getSeconds()));
  }
}
