// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.time.Clock;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

/**
 * Recurso {@code possessio-events}. Configuração: {@code --spi-realm-restapi-extension--possessio-events--keys=kid:base64url[,...]}
 * (chaves do cadastro, BK-I43). Sem chaves, o recurso responde 503 e não muda nada.
 */
public final class PossessioEventsResourceFactory implements RealmResourceProviderFactory {
  public static final String ID = "possessio-events";
  private static final Logger LOG = Logger.getLogger(PossessioEventsResourceFactory.class);
  private WebhookSignature signature;

  @Override
  public RealmResourceProvider create(KeycloakSession session) {
    PossessioEventsResource resource = new PossessioEventsResource(session, signature);
    return new RealmResourceProvider() {
      @Override
      public Object getResource() { return resource; }

      @Override
      public void close() {}
    };
  }

  @Override
  public void init(Config.Scope config) {
    String keys = config.get("keys");
    if (keys == null || keys.isBlank()) {
      LOG.warn("possessio: possessio-events sem keys; o recurso recusa tudo");
      return;
    }
    try {
      signature = WebhookSignature.fromConfig(keys, Clock.systemUTC());
    } catch (IllegalArgumentException e) {
      LOG.errorf("possessio: keys de possessio-events inválidas (%s)", e.getMessage());
    }
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() { return ID; }
}
