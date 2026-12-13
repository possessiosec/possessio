// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.List;
import java.util.Objects;

/**
 * Migração do estado compartilhado (Redis, cadastro) que acompanha um release. Só expand/contract
 * entra sozinho: adicionar é sempre compatível; remover ou alterar só o que nem N nem N-1 usam
 * mais, o que na prática empurra a remoção para dois ciclos depois (BK-U22).
 */
public record Migration(List<Change> changes) {
  public enum Op {
    ADD,
    REMOVE,
    ALTER
  }

  public record Change(Op op, String element) {
    public Change {
      Objects.requireNonNull(op, "op");
      if (element == null || element.isBlank()) throw new IllegalArgumentException("elemento vazio");
    }
  }

  public Migration {
    changes = List.copyOf(changes);
  }

  public static Migration none() {
    return new Migration(List.of());
  }
}
