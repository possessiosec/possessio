// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.Locale;
import java.util.Optional;

/**
 * Lado da resposta no MVP (BK-G71): só tipo de conteúdo declarado e tamanho máximo, contados como violação. DLP
 * de campos do corpo é o item de pesquisa R4. Os cabeçalhos declarados (BK-G70) vêm de
 * {@link RouteContract#responseHeaders()} e são escritos pelo proxy.
 */
public final class ResponseCheck {
  private final GuardTelemetry telemetry;

  public ResponseCheck(GuardTelemetry telemetry) { this.telemetry = telemetry; }

  public Optional<String> check(ContractSet set, String routeKey, String contentType, long bytes) {
    RouteContract r = set.route(routeKey);
    if (r == null) return Optional.empty();
    String v = null;
    if (r.responseContentType != null) {
      String t = contentType == null ? "" : contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
      if (!t.equals(r.responseContentType)) v = "response_content_type";
    }
    if (v == null && r.responseMaxBytes != null && bytes > r.responseMaxBytes) v = "response_too_large";
    if (v == null) return Optional.empty();
    try {
      telemetry.event(new GuardEvent("response_violation", set.application, set.release, routeKey, v, ""));
    } catch (RuntimeException ignored) {
      // BK-G90
    }
    return Optional.of(v);
  }
}
