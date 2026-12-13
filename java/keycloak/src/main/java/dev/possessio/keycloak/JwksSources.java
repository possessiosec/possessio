// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import dev.possessio.server.JwksSource;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.jboss.logging.Logger;

/**
 * Fontes do JWKS da borda. O arquivo é lido do disco; a URL é buscada em segundo plano, para que o login não faça
 * chamada de rede além da checagem de vínculo (BK-I50).
 */
final class JwksSources {
  private static final Logger LOG = Logger.getLogger(JwksSources.class);

  private JwksSources() {}

  static JwksSource file(Path path) {
    return () -> Files.readString(path, StandardCharsets.UTF_8);
  }

  /** Busca a URL agora e depois a cada {@code interval}; {@code fetch()} devolve o último texto obtido. */
  static JwksSource background(URI uri, Duration interval) {
    if (!"https".equalsIgnoreCase(uri.getScheme())) throw new IllegalArgumentException("JWKS da borda precisa de https");
    HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).followRedirects(HttpClient.Redirect.NEVER).build();
    AtomicReference<String> last = new AtomicReference<>();
    AtomicLong loadedAt = new AtomicLong(Long.MIN_VALUE);
    Runnable load = () -> {
      try {
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(3)).GET().build(),
            HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (r.statusCode() == 200 && r.body().length() <= 65_536) {
          last.set(r.body());
          loadedAt.set(System.currentTimeMillis());
        }
        else LOG.warnf("possessio: JWKS da borda respondeu %d", r.statusCode());
      } catch (IOException e) {
        LOG.warnf("possessio: falha ao buscar o JWKS da borda (%s)", e.getClass().getSimpleName());
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
    };
    ScheduledExecutorService s = Executors.newSingleThreadScheduledExecutor(r -> {
      Thread t = new Thread(r, "possessio-edge-jwks");
      t.setDaemon(true);
      return t;
    });
    s.scheduleWithFixedDelay(load, 0, interval.toSeconds(), TimeUnit.SECONDS);
    return () -> {
      String v = last.get();
      if (v == null) throw new IOException("JWKS da borda ainda não carregado");
      // texto mais velho que 1 h conta como falha, para que o resolvedor aplique a idade máxima
      if (System.currentTimeMillis() - loadedAt.get() > Duration.ofHours(1).toMillis()) throw new IOException("JWKS da borda velho");
      return v;
    };
  }
}
