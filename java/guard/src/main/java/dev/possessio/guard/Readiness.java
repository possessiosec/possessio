// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.List;

/**
 * Critério de prontidão para promoção automática (BK-G65), medido na última janela de {@code monitor} da rota.
 * Os limites são os padrões da spec e serão ajustados nos pilotos (R6).
 */
public final class Readiness {
  static final long MIN_SAMPLES = 1000;
  static final long MIN_IDENTITIES = 50;
  static final int MIN_BUSINESS_CYCLES = 2;
  static final int MIN_WINDOW_DAYS = 7;

  private Readiness() {}

  /** @param ready só quando nenhum motivo foi encontrado */
  public record Report(boolean ready, List<String> reasons) {}

  /**
   * @param confirmedLegitimateWouldDeny would-deny de identidades depois confirmadas legítimas (b)
   * @param businessCycles ciclos de negócio cobertos pela janela, por exemplo fechamentos de mês (c)
   * @param windowDays dias da janela de monitor
   * @param openIncident incidente aberto na rota (d)
   * @param regressionCorpus corpus de regressão da rota com valores sintéticos (e, BK-G32)
   */
  public static Report of(Proposal p, int confirmedLegitimateWouldDeny, int businessCycles, int windowDays,
      boolean openIncident, List<GuardRequest> regressionCorpus) {
    List<String> r = new ArrayList<>();
    Proposal.Coverage c = p.coverage();
    if (p.heldOutRefusals() > 0) r.add("held-out refusals: " + p.heldOutRefusals());
    if (confirmedLegitimateWouldDeny > 0) r.add("would-deny from confirmed legitimate identities");
    if (c.samples() < MIN_SAMPLES) r.add("samples below " + MIN_SAMPLES);
    if (c.identities() < MIN_IDENTITIES) r.add("identities below " + MIN_IDENTITIES);
    if (businessCycles < MIN_BUSINESS_CYCLES) r.add("fewer than " + MIN_BUSINESS_CYCLES + " business cycles");
    if (windowDays < MIN_WINDOW_DAYS) r.add("monitor window below " + MIN_WINDOW_DAYS + " days");
    if (!c.allSignedReleases()) r.add("traffic outside a signed release");
    if (openIncident || c.openIncident()) r.add("open incident on the route");
    Guard g = new Guard(e -> { });
    Policy proposed = Policy.of(p.proposed());
    int k = 0;
    for (GuardRequest q : regressionCorpus) {
      if (!g.evaluate(proposed, q).forwards()) r.add("regression corpus request " + k + " refused");
      k++;
    }
    return new Report(r.isEmpty(), List.copyOf(r));
  }
}
