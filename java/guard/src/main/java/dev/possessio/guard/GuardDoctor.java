// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.List;

/** Checagens passivas para o {@code possessio doctor}. */
public final class GuardDoctor {
  private GuardDoctor() {}

  /** Rotas com {@code body: opaque}: só cabeçalhos, caminho, query e tamanho valem nelas (BK-G22). */
  public static List<String> opaqueRoutes(ContractSet set) {
    List<String> out = new ArrayList<>();
    for (RouteContract r : set.routes) if (r.opaque) out.add(r.key());
    return out;
  }

  /** Rotas cujo corpo aceita campos extras ({@code additional_fields: allow}) em algum nível. */
  public static List<String> openObjects(ContractSet set) {
    List<String> out = new ArrayList<>();
    for (RouteContract r : set.routes) if (r.body != null && open(r.body)) out.add(r.key());
    return out;
  }

  private static boolean open(Schema s) {
    if (s.kind == Schema.Kind.OBJECT) {
      if (s.additionalAllowed) return true;
      for (Schema p : s.properties.values()) if (open(p)) return true;
    }
    return s.kind == Schema.Kind.ARRAY && open(s.items);
  }
}
