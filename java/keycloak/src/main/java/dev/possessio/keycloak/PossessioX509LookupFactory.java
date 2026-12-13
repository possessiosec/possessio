// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import dev.possessio.server.JwksKeyResolver;
import dev.possessio.server.JwksSource;
import java.net.URI;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.x509.X509ClientCertificateLookup;
import org.keycloak.services.x509.X509ClientCertificateLookupFactory;

/**
 * Ativação: {@code --spi-x509cert-lookup--provider=possessio} e, para o JWKS da borda, um destes:
 * {@code --spi-x509cert-lookup--possessio--jwks-file=/opt/keycloak/conf/edge-jwks.json} ou
 * {@code --spi-x509cert-lookup--possessio--jwks-url=https://...} (buscado em segundo plano). Opcional:
 * {@code --spi-x509cert-lookup--possessio--issuer=...}. Sem JWKS configurado, nenhum certificado é aceito.
 */
public final class PossessioX509LookupFactory implements X509ClientCertificateLookupFactory {
  public static final String ID = "possessio";
  private static final Logger LOG = Logger.getLogger(PossessioX509LookupFactory.class);

  private JwksKeyResolver keys;
  private String issuer;

  @Override
  public X509ClientCertificateLookup create(KeycloakSession session) {
    EdgeCertAssertion verifier = keys == null ? null
        : EdgeCertAssertion.builder().keys(keys).replay(new KeycloakReplayCache(session)).issuer(issuer).build();
    return new PossessioX509Lookup(session, verifier);
  }

  @Override
  public void init(Config.Scope config) {
    issuer = config.get("issuer");
    String file = config.get("jwks-file");
    String url = config.get("jwks-url");
    JwksSource source = null;
    if (file != null && !file.isBlank()) source = JwksSources.file(Path.of(file));
    else if (url != null && !url.isBlank()) source = JwksSources.background(URI.create(url), Duration.ofMinutes(5));
    if (source == null) {
      LOG.warn("possessio: x509cert-lookup sem jwks-file nem jwks-url; nenhum certificado será aceito");
      return;
    }
    keys = new JwksKeyResolver(source, Duration.ofSeconds(30), Duration.ofMinutes(1), Duration.ofHours(1), Clock.systemUTC());
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() { return ID; }
}
