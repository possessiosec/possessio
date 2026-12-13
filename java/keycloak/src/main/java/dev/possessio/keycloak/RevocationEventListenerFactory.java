// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import dev.possessio.server.Json;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import javax.net.ssl.SSLContext;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Listener {@code possessio-revocation}. Configuração do servidor:
 * {@code --spi-events-listener--possessio-revocation--webhook-url=https://registry.internal.example.com/v1/idp-events},
 * {@code --...--webhook-keys=kid:base64url[,kid:base64url]} e/ou {@code webhook-keystore}/{@code webhook-truststore}
 * (mTLS), {@code attempts} (padrão 8) e {@code base-delay-ms} (padrão 1000). Ative o listener no realm. Para ver
 * "usuário desativado" pelo console, ligue "Include representation" nos eventos administrativos do realm.
 */
public final class RevocationEventListenerFactory implements EventListenerProviderFactory {
  public static final String ID = "possessio-revocation";
  private static final Logger LOG = Logger.getLogger(RevocationEventListenerFactory.class);
  private WebhookDispatcher dispatcher;

  @Override
  public EventListenerProvider create(KeycloakSession session) { return new RevocationEventListener(dispatcher); }

  @Override
  public void init(Config.Scope config) {
    String url = config.get("webhook-url");
    if (url == null || url.isBlank()) {
      LOG.warn("possessio: possessio-revocation sem webhook-url; eventos não serão enviados");
      return;
    }
    try {
      URI uri = URI.create(url);
      if (!"https".equalsIgnoreCase(uri.getScheme())) throw new IllegalArgumentException("webhook precisa de https");
      String keys = config.get("webhook-keys");
      WebhookSignature sig = keys == null || keys.isBlank() ? null : WebhookSignature.fromConfig(keys, Clock.systemUTC());
      SSLContext tls = DeviceBindingExecutorFactory.sslContext(config, "webhook-");
      if (sig == null && tls == null) throw new IllegalArgumentException("sem mTLS nem assinatura (BK-I42)");
      HttpClient.Builder hb = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NEVER);
      if (tls != null) hb.sslContext(tls);
      HttpClient http = hb.build();
      WebhookDispatcher.Transport transport = body -> {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        HttpRequest.Builder rb = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5))
            .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(b));
        if (sig != null) rb.header(WebhookSignature.HEADER, sig.sign(b));
        try {
          int status = http.send(rb.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
          if (status / 100 != 2) throw new IOException("status " + status);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          throw new IOException("interrupted");
        }
      };
      dispatcher = new WebhookDispatcher(transport, config.getInt("attempts", 8),
          Duration.ofMillis(config.getInt("base-delay-ms", 1000)), RevocationEventListenerFactory::alarm);
    } catch (Exception e) {
      LOG.errorf("possessio.alarm=webhook_config_invalid (%s)", e.getMessage());
    }
  }

  static void alarm(WebhookDispatcher.Failure f) {
    String event = "?";
    String eventId = "?";
    try {
      var m = Json.parseObject(f.body());
      event = String.valueOf(m.get("event"));
      eventId = String.valueOf(m.get("event_id"));
    } catch (IllegalArgumentException ignored) {
      // corpo é nosso; nunca deveria falhar
    }
    LOG.errorf("possessio.alarm=webhook_delivery_failed event=%s event_id=%s attempts=%d last_error=%s", event, eventId,
        f.attempts(), f.lastError());
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() { if (dispatcher != null) dispatcher.close(); }

  @Override
  public String getId() { return ID; }
}
