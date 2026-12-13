// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.time.Instant;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Deriva sem manifesto assinado (rota nova desconhecida, digest do OpenAPI trocado, forma da resposta trocada)
 * é <b>incidente</b>, nunca gatilho de aprendizado (BK-G52). Enquanto houver incidente aberto na release, o
 * aprendizado e a promoção automática daquela release param (BK-G61, BK-G65 d).
 */
public final class DriftMonitor {
  private final ReleaseBinding binding;
  private final GuardTelemetry telemetry;
  private final Set<String> open = ConcurrentHashMap.newKeySet();

  public DriftMonitor(ReleaseBinding binding, GuardTelemetry telemetry) {
    this.binding = binding;
    this.telemetry = telemetry;
  }

  /** Registra uma rota vista no cluster. @return {@code true} se abriu (ou mantém) incidente de deriva. */
  public boolean observe(String cluster, String routeKey, Instant now) {
    ReleaseManifest m = binding.currentManifest(cluster);
    if (m != null && m.routes.contains(routeKey)) return false;
    String app = m == null ? "unknown" : m.application, rel = m == null ? "unknown" : m.release;
    open.add(app + "@" + rel);
    try {
      telemetry.event(new GuardEvent("drift_incident", app, rel, cluster, "route_not_in_signed_manifest", ""));
    } catch (RuntimeException ignored) {
      // BK-G90
    }
    return true;
  }

  /** Digest do OpenAPI visto numa sonda diferente do manifesto: incidente. */
  public boolean observeOpenApiDigest(String cluster, String sha256Hex) {
    ReleaseManifest m = binding.currentManifest(cluster);
    if (m != null && sha256Hex.equals(m.openapiSha256)) return false;
    open.add((m == null ? "unknown" : m.application) + "@" + (m == null ? "unknown" : m.release));
    return true;
  }

  public boolean hasOpenIncident(String application, String release) { return open.contains(application + "@" + release); }

  public void close(String application, String release) { open.remove(application + "@" + release); }
}
