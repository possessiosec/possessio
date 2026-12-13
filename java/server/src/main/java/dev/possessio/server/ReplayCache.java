// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.time.Duration;

/** Memória de {@code jti} já vistos, por {@code jkt}. Em produção, compartilhada entre nós (ex.: Redis SET NX EX). */
@FunctionalInterface
public interface ReplayCache {
  /** Grava o par e devolve {@code true} se ele não tinha sido visto dentro de {@code ttl}. Precisa ser atômico. */
  boolean firstSeen(String jkt, String jti, Duration ttl);
}
