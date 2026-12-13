// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Prazo de correção de uma CVE num componente de borda (Envoy, BoringSSL, Coraza/CRS, Go, gate),
 * BK-EX50 e BK-EX51. Função pura: severidade, exposição e o início do relógio entram, prazos saem.
 *
 * <ul>
 *   <li>Crítica (CVSS ≥ 9) explorada (KEV ou exploração conhecida) e alcançável pela borda: 72 h.
 *   <li>Crítica sem exploração ou não alcançável, e alta: 7 d. Média: 30 d. Baixa: próximo ciclo.
 *   <li>Patch virtual em 24 h para crítica ou alta explorada e alcançável por HTTP. Falha antes do
 *       HTTP (handshake TLS, framing HTTP/2) não tem patch virtual: só o binário ou desligar o
 *       recurso (BK-EX53).
 * </ul>
 */
public record PatchDeadline(
    Tier tier, Instant clockStart, Optional<Instant> patchBy, Optional<Instant> virtualPatchBy) {
  public static final Duration CRITICAL_EXPLOITABLE = Duration.ofHours(72);
  public static final Duration CRITICAL_OR_HIGH = Duration.ofDays(7);
  public static final Duration MEDIUM = Duration.ofDays(30);
  public static final Duration VIRTUAL_PATCH = Duration.ofHours(24);

  public enum Tier {
    CRITICAL_EXPLOITABLE,
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW
  }

  /**
   * Exposição: {@code exploited} é KEV ou exploração conhecida; {@code edgeReachable} é alcançável
   * por quem fala com a borda; {@code httpReachable} é alcançável já como pedido HTTP lido, onde o
   * WAF consegue ver (implica {@code edgeReachable}).
   */
  public record Exposure(boolean exploited, boolean edgeReachable, boolean httpReachable) {
    public Exposure {
      if (httpReachable && !edgeReachable)
        throw new IllegalArgumentException("alcançável por HTTP implica alcançável pela borda");
    }
  }

  public PatchDeadline {
    Objects.requireNonNull(tier, "tier");
    Objects.requireNonNull(clockStart, "clockStart");
    Objects.requireNonNull(patchBy, "patchBy");
    Objects.requireNonNull(virtualPatchBy, "virtualPatchBy");
  }

  /**
   * O relógio começa no que vier primeiro: publicação pública ou aviso ao mantenedor (BK-EX50).
   *
   * @throws IllegalArgumentException sem nenhum dos dois instantes
   */
  public static PatchDeadline of(
      Cve cve, Exposure exposure, Optional<Instant> published, Optional<Instant> maintainerNotified) {
    Objects.requireNonNull(cve, "cve");
    Objects.requireNonNull(exposure, "exposure");
    Instant start;
    if (published.isPresent() && maintainerNotified.isPresent())
      start = published.get().isBefore(maintainerNotified.get()) ? published.get() : maintainerNotified.get();
    else
      start = published.or(() -> maintainerNotified)
          .orElseThrow(() -> new IllegalArgumentException("sem publicação nem aviso: o relógio não tem início"));
    Tier tier = switch (cve.severity()) {
      case CRITICAL -> exposure.exploited() && exposure.edgeReachable() ? Tier.CRITICAL_EXPLOITABLE : Tier.CRITICAL;
      case HIGH -> Tier.HIGH;
      case MEDIUM -> Tier.MEDIUM;
      case LOW -> Tier.LOW;
    };
    Optional<Instant> patchBy = switch (tier) {
      case CRITICAL_EXPLOITABLE -> Optional.of(start.plus(CRITICAL_EXPLOITABLE));
      case CRITICAL, HIGH -> Optional.of(start.plus(CRITICAL_OR_HIGH));
      case MEDIUM -> Optional.of(start.plus(MEDIUM));
      case LOW -> Optional.empty(); // próximo ciclo do updater (BK-U10)
    };
    boolean severe = cve.severity() == Severity.CRITICAL || cve.severity() == Severity.HIGH;
    Optional<Instant> vp = severe && exposure.exploited() && exposure.httpReachable()
        ? Optional.of(start.plus(VIRTUAL_PATCH))
        : Optional.empty();
    return new PatchDeadline(tier, start, patchBy, vp);
  }

  /** O patch do binário passou do prazo em {@code now}; baixa nunca vence (vai no próximo ciclo). */
  public boolean overdue(Instant now) {
    return patchBy.map(t -> !now.isBefore(t)).orElse(false);
  }
}
