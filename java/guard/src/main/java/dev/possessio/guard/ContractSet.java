// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.List;

/**
 * Conjunto de contratos de uma aplicação numa release, compilado da forma intermediária canônica (BK-G10).
 * {@code complete} recusa toda rota, método e tipo de conteúdo não declarados (BK-G12).
 */
public final class ContractSet {
  final String application;
  final String release;
  final boolean complete;
  final Mode mode;
  final List<RouteContract> routes;
  private final byte[] canonical;
  private final String digest;

  ContractSet(String application, String release, boolean complete, Mode mode, List<RouteContract> routes, byte[] canonical) {
    this.application = application; this.release = release; this.complete = complete; this.mode = mode;
    this.routes = List.copyOf(routes); this.canonical = canonical; this.digest = CanonicalJson.sha256Hex(canonical);
  }

  public String application() { return application; }

  public String release() { return release; }

  public boolean complete() { return complete; }

  public Mode mode() { return mode; }

  public List<RouteContract> routes() { return routes; }

  public RouteContract route(String key) {
    for (RouteContract r : routes) if (r.key().equals(key)) return r;
    return null;
  }

  /** Bytes canônicos da forma intermediária: o que se assina no pacote de política (BK-R). */
  public byte[] canonicalBytes() { return canonical.clone(); }

  /** SHA-256 hex da forma canônica. */
  public String digest() { return digest; }

  /** Resultado da busca de rota: a rota, ou se o caminho existe só com outro método. */
  record Match(RouteContract route, boolean pathKnown) {}

  Match match(String method, List<String> rawSegments) {
    RouteContract best = null;
    boolean pathKnown = false;
    for (RouteContract r : routes) {
      if (!r.matchesPath(rawSegments)) continue;
      pathKnown = true;
      if (!r.method.equals(method)) continue;
      if (best == null || r.staticSegments() > best.staticSegments()) best = r;
    }
    return new Match(best, pathKnown);
  }
}
