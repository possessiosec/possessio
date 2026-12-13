// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.List;

/**
 * Portão de CI antes da assinatura (BK-G32): o patch, forçado a {@code enforce}, tem de recusar a própria
 * evidência e não pode recusar nenhuma requisição do corpus de regressão que o contrato sozinho aceita. O
 * corpus é gravado em {@code monitor} com valores sintéticos do mesmo formato (BK-G92).
 */
public final class PatchCi {
  private PatchCi() {}

  /** @param signable {@code true} só sem nenhum motivo */
  public record Result(boolean signable, List<String> reasons) {}

  public static Result check(VirtualPatch patch, Policy base, List<GuardRequest> regressionCorpus) {
    Guard g = new Guard(e -> { });
    List<String> reasons = new ArrayList<>();
    Policy withPatch = base.withPatches(append(base.patches(), patch.enforced()));
    Decision ev = g.evaluate(withPatch, patch.evidence());
    if (ev.forwards()) reasons.add("evidence is not refused by the patch");
    int k = 0;
    for (GuardRequest r : regressionCorpus) {
      Decision before = g.evaluate(base, r), after = g.evaluate(withPatch, r);
      if (before.forwards() && !after.forwards()) reasons.add("regression: corpus request " + k + " is refused with the patch");
      k++;
    }
    return new Result(reasons.isEmpty(), List.copyOf(reasons));
  }

  private static List<VirtualPatch> append(List<VirtualPatch> l, VirtualPatch p) {
    List<VirtualPatch> out = new ArrayList<>(l);
    out.add(p);
    return out;
  }
}
