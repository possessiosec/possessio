// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Material de confiança que um release fixa: CAs, pins SPKI e raízes de confiança do canal. Nada
 * disso muda num ciclo automático (BK-U12).
 */
public record Trust(Set<String> cas, Set<String> pins, Set<String> trustRoots) {
  public Trust {
    cas = Set.copyOf(cas);
    pins = Set.copyOf(pins);
    trustRoots = Set.copyOf(trustRoots);
  }

  /** Nomes dos conjuntos que diferem entre {@code this} e {@code other}; vazio quando iguais. */
  public List<String> changedFrom(Trust other) {
    List<String> out = new ArrayList<>();
    if (!cas.equals(other.cas)) out.add("CA");
    if (!pins.equals(other.pins)) out.add("pin");
    if (!trustRoots.equals(other.trustRoots)) out.add("raiz de confiança");
    return out;
  }
}
