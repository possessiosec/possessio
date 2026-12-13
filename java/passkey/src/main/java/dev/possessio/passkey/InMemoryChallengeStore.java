// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Armazenamento em memória, para uma instância só e para testes. */
public final class InMemoryChallengeStore implements ChallengeStore {
  private final ConcurrentHashMap<String, StoredChallenge> map = new ConcurrentHashMap<>();

  @Override public void put(StoredChallenge c) { map.put(c.id(), c); }

  @Override public Optional<StoredChallenge> get(String id) { return id == null ? Optional.empty() : Optional.ofNullable(map.get(id)); }

  @Override public boolean consume(String id) {
    boolean[] won = {false};
    map.computeIfPresent(id, (k, c) -> {
      if (c.used()) return c;
      won[0] = true;
      return c.consumed();
    });
    return won[0];
  }

  @Override public void remove(String id) { map.remove(id); }

  @Override public String toString() { return "InMemoryChallengeStore[size=" + map.size() + "]"; }
}
