// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * O {@code possessio.lock} de um release da suíte (BK-L42), mais o que o updater precisa para
 * decidir se ele pode entrar sozinho:
 *
 * <ul>
 *   <li>{@code trust}: CAs, pins e raízes (BK-U12);
 *   <li>{@code keyRefs}: referências às chaves de assinatura, sempre em KMS ou HSM, nunca o
 *       material (BK-U20);
 *   <li>{@code schemaRequires}: elementos do estado compartilhado que esta versão lê ou escreve
 *       (BK-U22).
 * </ul>
 */
public record Lock(
    Version version,
    Map<String, Component> components,
    Trust trust,
    Set<String> keyRefs,
    Set<String> schemaRequires) {
  public Lock {
    Objects.requireNonNull(version, "version");
    Objects.requireNonNull(trust, "trust");
    if (components.isEmpty()) throw new IllegalArgumentException("lock sem componentes");
    for (Map.Entry<String, Component> e : components.entrySet())
      if (!e.getKey().equals(e.getValue().name()))
        throw new IllegalArgumentException("chave do lock difere do nome: " + e.getKey());
    components = Map.copyOf(new TreeMap<>(components));
    keyRefs = Set.copyOf(keyRefs);
    schemaRequires = Set.copyOf(schemaRequires);
  }
}
