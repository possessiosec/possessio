// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

import java.util.Set;

/** Configuração de um caso do validador. Tempos em segundos; {@code now} fixa o relógio. */
public record ValidatorConfig(long now, long maxAge, long skew, boolean requireNonce, Set<String> nonces) {
  public ValidatorConfig {
    nonces = Set.copyOf(nonces);
  }
}
