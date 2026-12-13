// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.io.IOException;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Entrega assíncrona de eventos ao cadastro (BK-I40, BK-I44): nunca bloqueia quem chama, tenta de novo com espera
 * exponencial (base, 2×, 4×… com até 10 % de variação para cima) e chama o alarme depois da última tentativa.
 */
public final class WebhookDispatcher implements AutoCloseable {
  /** Envia um corpo; lança em qualquer falha (status não 2xx incluso). */
  @FunctionalInterface
  public interface Transport {
    void send(String body) throws IOException;
  }

  /** Entrega que desistiu. */
  public record Failure(String body, int attempts, String lastError) {}

  private final Transport transport;
  private final int maxAttempts;
  private final long baseMillis;
  private final Consumer<Failure> alarm;
  private final ScheduledExecutorService pool;

  public WebhookDispatcher(Transport transport, int maxAttempts, Duration baseDelay, Consumer<Failure> alarm) {
    if (maxAttempts < 1) throw new IllegalArgumentException("maxAttempts");
    this.transport = Objects.requireNonNull(transport);
    this.maxAttempts = maxAttempts;
    this.baseMillis = baseDelay.toMillis();
    this.alarm = Objects.requireNonNull(alarm);
    this.pool = Executors.newScheduledThreadPool(1, r -> {
      Thread t = new Thread(r, "possessio-webhook");
      t.setDaemon(true);
      return t;
    });
  }

  public void submit(String body) {
    schedule(body, 1, 0);
  }

  private void schedule(String body, int attempt, long delayMillis) {
    try {
      pool.schedule(() -> run(body, attempt), delayMillis, TimeUnit.MILLISECONDS);
    } catch (RejectedExecutionException e) {
      alarm.accept(new Failure(body, attempt - 1, "dispatcher closed"));
    }
  }

  private void run(String body, int attempt) {
    try {
      transport.send(body);
    } catch (IOException | RuntimeException e) {
      if (attempt >= maxAttempts) {
        alarm.accept(new Failure(body, attempt, e.getClass().getSimpleName()));
        return;
      }
      long delay = baseMillis << Math.min(attempt - 1, 20);
      delay += ThreadLocalRandom.current().nextLong(delay / 10 + 1);
      schedule(body, attempt + 1, delay);
    }
  }

  @Override
  public void close() { pool.shutdownNow(); }
}
