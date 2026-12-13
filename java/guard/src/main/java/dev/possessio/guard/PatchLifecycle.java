// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Ciclo de vida de um patch no plano de controle (BK-G33..G35). Toda mudança de estado é auditada pela
 * telemetria. O rebaixamento por pico de recusas é o único afrouxamento sem a segunda assinatura do BK-R14,
 * porque foi aprovado junto com o patch (BK-G33).
 */
public final class PatchLifecycle {
  static final Duration OBSERVATION = Duration.ofDays(14);
  static final double MIN_BASELINE = 0.001;
  private final GuardTelemetry audit;

  public PatchLifecycle(GuardTelemetry audit) { this.audit = audit; }

  private void record(VirtualPatch p, String kind, String detail) {
    try {
      audit.event(new GuardEvent(kind, p.application, p.release, p.id, detail, ""));
    } catch (RuntimeException ignored) {
      // auditoria fora do ar não muda o estado decidido
    }
  }

  /**
   * BK-G33: taxa de recusa da rota acima de {@code refusal_multiple} × linha de base leva o patch a
   * {@code monitor} e chama o dono.
   */
  public VirtualPatch onRefusalRate(VirtualPatch p, double refusalRate, double baseline) {
    if (p.mode != Mode.ENFORCE || p.retired) return p;
    if (refusalRate <= p.refusalMultiple * Math.max(baseline, MIN_BASELINE)) return p;
    record(p, "patch_demoted", "refusal_spike");
    record(p, "page_owner", p.owner);
    return p.withMode(Mode.MONITOR, false, p.observingSince);
  }

  /**
   * BK-G34: alarmes a 14 e 3 dias; vencido, o patch <b>continua valendo</b> e vira dívida de segurança que
   * escala por semana até ser renovado ou aposentado. Devolve os eventos emitidos.
   */
  public List<String> expiryCheck(VirtualPatch p, Instant now) {
    if (p.retired) return List.of();
    String kind;
    if (!now.isBefore(p.expiresAt)) {
      long weeks = Duration.between(p.expiresAt, now).toDays() / 7;
      kind = "security_debt_week_" + weeks;
    } else {
      Duration left = Duration.between(now, p.expiresAt);
      if (left.compareTo(Duration.ofDays(3)) <= 0) kind = "patch_expiry_alarm_3d";
      else if (left.compareTo(Duration.ofDays(14)) <= 0) kind = "patch_expiry_alarm_14d";
      else return List.of();
    }
    record(p, kind, p.owner);
    return List.of(kind);
  }

  /** BK-G35: o manifesto de release diz que a correção está no ar; o patch passa a {@code monitor} e observa. */
  public VirtualPatch onFixDeployed(VirtualPatch p, Instant now) {
    record(p, "patch_fix_deployed", "monitor");
    return p.withMode(Mode.MONITOR, false, now);
  }

  /** BK-G35: manifesto assinado que lista a referência do patch entre as correções leva o patch a monitor. */
  public VirtualPatch onManifest(VirtualPatch p, ReleaseManifest m, Instant now) {
    if (p.retired || p.mode != Mode.ENFORCE || !m.application.equals(p.application) || !m.fixes.contains(p.reference)) return p;
    return onFixDeployed(p, now);
  }

  /** BK-G35: depois da janela de observação sem nenhum casamento, o patch é aposentado. */
  public VirtualPatch retireIfQuiet(VirtualPatch p, long matchesInWindow, Instant now) {
    if (p.observingSince == null || p.retired) return p;
    if (Duration.between(p.observingSince, now).compareTo(OBSERVATION) < 0) return p;
    if (matchesInWindow > 0) {
      record(p, "patch_retirement_blocked", "matches_in_window");
      return p;
    }
    record(p, "patch_retired", "quiet_window");
    return p.withMode(Mode.MONITOR, true, p.observingSince);
  }
}
