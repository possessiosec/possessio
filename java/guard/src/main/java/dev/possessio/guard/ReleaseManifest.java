// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Manifesto de release assinado pelo pipeline de deploy (BK-G50): qual release serve qual cluster upstream,
 * com digest do artefato e do OpenAPI, rotas declaradas e correções incluídas. É a única fonte da release; um
 * cabeçalho do cliente ou do backend nunca é.
 */
public final class ReleaseManifest {
  public static final String FORMAT = "possessio-release/1";
  final String application;
  final String release;
  final String upstreamCluster;
  final String artifactSha256;
  final String openapiSha256;
  final Set<String> routes;
  final Set<String> fixes;
  final Instant issuedAt;

  private ReleaseManifest(String application, String release, String cluster, String artifact, String openapi,
      Set<String> routes, Set<String> fixes, Instant issuedAt) {
    this.application = application; this.release = release; this.upstreamCluster = cluster;
    this.artifactSha256 = artifact; this.openapiSha256 = openapi; this.routes = routes; this.fixes = fixes;
    this.issuedAt = issuedAt;
  }

  public String application() { return application; }

  public String release() { return release; }

  public String upstreamCluster() { return upstreamCluster; }

  public Set<String> routes() { return routes; }

  /** Referências de achados (CWE, CVE, id) corrigidas nesta release (BK-G35). */
  public Set<String> fixes() { return fixes; }

  /** @throws CompileException sem assinatura válida de um pipeline confiável, ou com campo inválido. */
  @SuppressWarnings("unchecked")
  public static ReleaseManifest verify(SignedEnvelope env, Map<String, PublicKey> trustedPipelines) {
    if (env.validSigners("pipeline", trustedPipelines).isEmpty()) throw new CompileException("release manifest without a valid pipeline signature");
    Object root;
    try {
      root = StrictJson.parse(env.payload());
    } catch (AmbiguousInputException e) {
      throw new CompileException("release manifest is not strict JSON");
    }
    if (!(root instanceof Map)) throw new CompileException("release manifest must be an object");
    Map<String, Object> m = (Map<String, Object>) root;
    List<String> errors = new ArrayList<>();
    if (!FORMAT.equals(m.get("format"))) errors.add("format must be " + FORMAT);
    for (String k : List.of("application", "release", "upstream_cluster", "artifact_sha256", "issued_at")) {
      if (!(m.get(k) instanceof String s) || s.isEmpty()) errors.add(k + " is required");
    }
    if (m.get("artifact_sha256") instanceof String a && !a.matches("[0-9a-f]{64}")) errors.add("artifact_sha256 must be hex SHA-256");
    if (!(m.get("routes") instanceof List)) errors.add("routes is required");
    if (!errors.isEmpty()) throw CompileException.of(errors);
    Instant issued;
    try { issued = Instant.parse((String) m.get("issued_at")); } catch (RuntimeException e) { throw new CompileException("issued_at"); }
    return new ReleaseManifest((String) m.get("application"), (String) m.get("release"), (String) m.get("upstream_cluster"),
        (String) m.get("artifact_sha256"), (String) m.get("openapi_sha256"), strings(m.get("routes")), strings(m.getOrDefault("fixes", List.of())), issued);
  }

  private static Set<String> strings(Object o) {
    Set<String> out = new java.util.LinkedHashSet<>();
    if (o instanceof List<?> l) for (Object x : l) if (x instanceof String s) out.add(s);
    return Set.copyOf(out);
  }
}
