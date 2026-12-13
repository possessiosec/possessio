// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.admin.AdminEvent;

/** Listener {@code possessio-revocation} (BK-I40, BK-I44): enfileira os eventos que encerram confiança. */
final class RevocationEventListener implements EventListenerProvider {
  private final WebhookDispatcher dispatcher;

  RevocationEventListener(WebhookDispatcher dispatcher) { this.dispatcher = dispatcher; }

  @Override
  public void onEvent(Event event) {
    if (dispatcher == null || event.getUserId() == null || event.getError() != null) return;
    RevocationEvents.fromUserEvent(event.getType() == null ? null : event.getType().name()).ifPresent(kind ->
        dispatcher.submit(RevocationEvents.body(kind, id(event.getId()), realm(event.getRealmName(), event.getRealmId()),
            event.getUserId(), Instant.ofEpochMilli(event.getTime()))));
  }

  @Override
  public void onEvent(AdminEvent event, boolean includeRepresentation) {
    if (dispatcher == null || event.getError() != null || event.getOperationType() == null) return;
    Optional<String> kind = RevocationEvents.fromAdminEvent(event.getResourceTypeAsString(), event.getOperationType().name(),
        event.getResourcePath(), includeRepresentation ? event.getRepresentation() : null);
    Optional<String> user = RevocationEvents.userIdFromPath(event.getResourcePath());
    if (kind.isEmpty() || user.isEmpty()) return;
    dispatcher.submit(RevocationEvents.body(kind.get(), id(event.getId()), realm(event.getRealmName(), event.getRealmId()),
        user.get(), Instant.ofEpochMilli(event.getTime())));
  }

  private static String id(String id) { return id != null ? id : UUID.randomUUID().toString(); }

  private static String realm(String name, String id) { return name != null ? name : id; }

  @Override
  public void close() {}
}
