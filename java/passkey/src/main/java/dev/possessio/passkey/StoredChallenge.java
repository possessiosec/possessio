// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.time.Instant;

/**
 * Desafio guardado: bytes, propósito, {@code jkt} do proof que o pediu, hash da operação (só no
 * step-up), validade e se já foi consumido. {@code toString} não mostra o desafio (BK-W8).
 */
public record StoredChallenge(String id, byte[] challenge, Purpose purpose, String jkt, String opHash, Instant expiresAt,
    boolean used) {
  public StoredChallenge {
    challenge = challenge.clone();
  }

  @Override public byte[] challenge() { return challenge.clone(); }

  StoredChallenge consumed() { return new StoredChallenge(id, challenge, purpose, jkt, opHash, expiresAt, true); }

  @Override public boolean equals(Object o) {
    return o instanceof StoredChallenge s && s.id.equals(id) && s.used == used;
  }

  @Override public int hashCode() { return id.hashCode() * 31 + (used ? 1 : 0); }

  @Override public String toString() {
    return "StoredChallenge[purpose=" + purpose + ", expiresAt=" + expiresAt + ", used=" + used + "]";
  }
}
