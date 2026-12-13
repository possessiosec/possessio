// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Instant;
import java.util.Objects;

/**
 * Release candidato resolvido do canal assinado: o lock, a migração, e os metadados do índice no
 * estilo TUF, versão monotônica e validade (BK-L44).
 */
public record Release(Lock lock, Migration migration, long indexVersion, Instant indexExpires) {
  public Release {
    Objects.requireNonNull(lock, "lock");
    Objects.requireNonNull(migration, "migration");
    Objects.requireNonNull(indexExpires, "indexExpires");
    if (indexVersion < 1) throw new IllegalArgumentException("versão de índice inválida");
  }

  public Version version() {
    return lock.version();
  }
}
