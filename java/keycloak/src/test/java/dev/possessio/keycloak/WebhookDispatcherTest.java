// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** BK-I40, BK-I44: entrega fora do caminho do login, com nova tentativa e alarme quando desiste. */
class WebhookDispatcherTest {
  @Test
  void deliversAsynchronously() throws Exception {
    CountDownLatch done = new CountDownLatch(1);
    List<String> got = new CopyOnWriteArrayList<>();
    WebhookDispatcher d = new WebhookDispatcher(body -> { got.add(body); done.countDown(); }, 3, Duration.ofMillis(10), f -> fail());
    d.submit("{\"a\":1}");
    assertTrue(done.await(2, TimeUnit.SECONDS));
    assertEquals(List.of("{\"a\":1}"), got);
    d.close();
  }

  @Test
  void submitNeverBlocksOnASlowReceiver() {
    WebhookDispatcher d = new WebhookDispatcher(body -> sleep(2000), 1, Duration.ofMillis(10), f -> {});
    long t0 = System.nanoTime();
    d.submit("x");
    assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0) < 200);
    d.close();
  }

  @Test
  void retriesWithBackoffThenSucceeds() throws Exception {
    AtomicInteger calls = new AtomicInteger();
    CountDownLatch done = new CountDownLatch(1);
    List<Long> at = new CopyOnWriteArrayList<>();
    WebhookDispatcher d = new WebhookDispatcher(body -> {
      at.add(System.nanoTime());
      if (calls.incrementAndGet() < 3) throw new IOException("down");
      done.countDown();
    }, 5, Duration.ofMillis(50), f -> fail("não deveria alarmar"));
    d.submit("x");
    assertTrue(done.await(3, TimeUnit.SECONDS));
    assertEquals(3, calls.get());
    long gap1 = TimeUnit.NANOSECONDS.toMillis(at.get(1) - at.get(0));
    long gap2 = TimeUnit.NANOSECONDS.toMillis(at.get(2) - at.get(1));
    assertTrue(gap1 >= 40, "primeira espera ~50 ms, foi " + gap1);
    assertTrue(gap2 >= 80, "segunda espera ~100 ms, foi " + gap2);
    d.close();
  }

  @Test
  void alarmsAfterLastAttempt() throws Exception {
    AtomicInteger calls = new AtomicInteger();
    CountDownLatch alarm = new CountDownLatch(1);
    List<WebhookDispatcher.Failure> failures = new CopyOnWriteArrayList<>();
    WebhookDispatcher d = new WebhookDispatcher(body -> { calls.incrementAndGet(); throw new IOException("down"); },
        3, Duration.ofMillis(10), f -> { failures.add(f); alarm.countDown(); });
    d.submit("x");
    assertTrue(alarm.await(3, TimeUnit.SECONDS));
    assertEquals(3, calls.get());
    assertEquals(3, failures.get(0).attempts());
    assertEquals("x", failures.get(0).body());
    d.close();
  }

  static void sleep(long ms) {
    try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
  }
}
