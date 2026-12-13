// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import dev.possessio.keycloak.BindingClient.Status;

/** Regra do BK-I21, sem dependência do Keycloak. O escopo completo só sai para chave de aparelho registrado. */
public final class DeviceBindingPolicy {
  private DeviceBindingPolicy() {}

  /** Resultado para o token. */
  public enum Outcome { FULL, ENROLL_ONLY, REFUSE }

  public static Outcome decide(Status status, boolean enrollmentAllowed) {
    return switch (status) {
      case REGISTERED -> Outcome.FULL;
      case UNREGISTERED -> enrollmentAllowed ? Outcome.ENROLL_ONLY : Outcome.REFUSE;
      case REVOKED, MISMATCH -> Outcome.REFUSE;
    };
  }

  /** O escopo de matrícula substitui todo o escopo pedido, não se soma a ele (BK-I25). */
  public static String restrictScope(String requested, String enrollScope) { return enrollScope; }
}
