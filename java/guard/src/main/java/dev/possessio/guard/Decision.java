// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.List;

/**
 * Veredito do guard. {@code ALLOW} repassa a requisição original sem mudar nada (BK-G21); {@code DENY} responde
 * {@link #status()} com {@link #reason()} e o caminho do campo, nunca o valor (BK-G14); {@code STEP_UP} pede
 * reautenticação pelo módulo de passkey (BK-W), vindo de um patch.
 *
 * @param wouldDeny o que o {@code enforce} recusaria, registrado em {@code monitor} (BK-G13)
 */
public record Decision(Action action, int status, String reason, String violation, String fieldPath,
    List<Violation> wouldDeny) {
  public enum Action { ALLOW, DENY, STEP_UP }

  public Decision {
    wouldDeny = List.copyOf(wouldDeny);
    if ((action == Action.ALLOW) != (status == 200)) throw new IllegalArgumentException("status incoerente");
  }

  static Decision allow(List<Violation> wouldDeny) { return new Decision(Action.ALLOW, 200, null, null, null, wouldDeny); }

  static Decision deny(Violation v) { return new Decision(Action.DENY, v.status(), v.reason(), v.type(), v.path(), List.of()); }

  static Decision stepUp(Violation v) { return new Decision(Action.STEP_UP, 401, "step_up_required", v.type(), v.path(), List.of()); }

  static Decision unavailable() { return new Decision(Action.DENY, 503, "guard_unavailable", null, null, List.of()); }

  public boolean forwards() { return action == Action.ALLOW; }

  /** Alvo que o backend recebe: o mesmo objeto da requisição. */
  public String forwardTarget(GuardRequest r) {
    if (!forwards()) throw new IllegalStateException("recusa não repassa");
    return r.target();
  }

  /** Corpo que o backend recebe: o mesmo array da requisição, nunca reserializado. */
  public byte[] forwardBody(GuardRequest r) {
    if (!forwards()) throw new IllegalStateException("recusa não repassa");
    return r.body();
  }
}
