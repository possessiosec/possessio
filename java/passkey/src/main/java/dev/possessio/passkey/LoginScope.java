// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/** BK-W3: passkey prova o usuário, nunca o aparelho. */
public final class LoginScope {
  private LoginScope() {}

  /**
   * Escopo do token emitido depois de login com passkey.
   *
   * @param deviceRegisteredForUser o {@code jkt} da sessão pertence a aparelho ativo do usuário
   *     (consulta ao cadastro; na falha do cadastro, falhe fechado e passe {@code false})
   * @param requested escopos pedidos
   * @param enrollmentScope escopo de matrícula da implantação (por exemplo {@code enroll})
   * @return só o escopo de matrícula em aparelho desconhecido; senão o pedido, sem o de matrícula
   */
  public static Set<String> afterPasskeyLogin(boolean deviceRegisteredForUser, Set<String> requested, String enrollmentScope) {
    Objects.requireNonNull(enrollmentScope, "enrollmentScope");
    if (!deviceRegisteredForUser) return Set.of(enrollmentScope);
    Set<String> out = new HashSet<>(requested);
    out.remove(enrollmentScope);
    return Set.copyOf(out);
  }
}
