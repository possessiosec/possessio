// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;

/** Cache de replay em memória, para um único nó ou testes. Com vários nós, use um cache compartilhado. */
public final class InMemoryReplayCache implements ReplayCache {
  private static final int SWEEP_THRESHOLD = 100_000;
  private final ConcurrentHashMap<String, Long> seen = new ConcurrentHashMap<>();
  private final Clock clock;

  public InMemoryReplayCache() { this(Clock.systemUTC()); }

  public InMemoryReplayCache(Clock clock) { this.clock = clock; }

  @Override
  public boolean firstSeen(String jkt, String jti, Duration ttl) {
    long now = clock.millis();
    if (seen.size() > SWEEP_THRESHOLD) seen.entrySet().removeIf(e -> e.getValue() <= now);
    long expires = now + ttl.toMillis();
    boolean[] fresh = {false};
    seen.compute(jkt + ' ' + jti, (k, old) -> {
      if (old == null || old <= now) {
        fresh[0] = true;
        return expires;
      }
      return old;
    });
    return fresh[0];
  }
}
