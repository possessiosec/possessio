// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.util.Optional;

/**
 * Onde os desafios ficam. Em mais de uma instância, use um armazenamento compartilhado com
 * consumo atômico (por exemplo, compare-and-set no Redis ou {@code UPDATE ... WHERE used = false}).
 */
public interface ChallengeStore {
  void put(StoredChallenge challenge);

  Optional<StoredChallenge> get(String id);

  /** Marca como usado; {@code true} só para a única chamada que fez a troca. */
  boolean consume(String id);

  void remove(String id);
}
