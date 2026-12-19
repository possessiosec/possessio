// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

import java.util.List;
import java.util.Set;

/**
 * Configuração de um caso do validador. Tempos em segundos; {@code now} fixa o relógio. {@code algs} é a lista de
 * algoritmos DPoP aceitos (S-0064); vazia, vale o padrão do validador (ES384 e ES256).
 */
public record ValidatorConfig(long now, long maxAge, long skew, boolean requireNonce, Set<String> nonces, List<String> algs) {
  public ValidatorConfig {
    nonces = Set.copyOf(nonces);
    algs = List.copyOf(algs);
  }

  /** Configuração sem lista de algoritmos: vale o padrão do validador. */
  public ValidatorConfig(long now, long maxAge, long skew, boolean requireNonce, Set<String> nonces) {
    this(now, maxAge, skew, requireNonce, nonces, List.of());
  }
}
