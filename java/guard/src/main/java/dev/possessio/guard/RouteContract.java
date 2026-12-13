// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.List;
import java.util.Map;

/**
 * Contrato de uma rota de uma release (BK-G10): método, modelo de caminho, tipo de conteúdo, schema do corpo
 * (ou corpo opaco, BK-G22), parâmetros de caminho e de query, limites e modo.
 */
public final class RouteContract {
  final String method;
  final String path;
  final List<String> segments;
  final String contentType;
  final boolean opaque;
  final Schema body;
  final Map<String, Schema> pathParams;
  final Map<String, Schema> query;
  final int maxBodyBytes;
  final int maxDepth;
  final Mode mode;
  final Long latencyBudgetNanos;
  final String responseContentType;
  final Long responseMaxBytes;
  final Map<String, String> responseHeaders;

  RouteContract(String method, String path, String contentType, boolean opaque, Schema body,
      Map<String, Schema> pathParams, Map<String, Schema> query, int maxBodyBytes, int maxDepth, Mode mode,
      Long latencyBudgetNanos, String responseContentType, Long responseMaxBytes, Map<String, String> responseHeaders) {
    this.method = method; this.path = path; this.segments = List.of(path.substring(1).split("/", -1));
    this.contentType = contentType; this.opaque = opaque; this.body = body; this.pathParams = pathParams;
    this.query = query; this.maxBodyBytes = maxBodyBytes; this.maxDepth = maxDepth; this.mode = mode;
    this.latencyBudgetNanos = latencyBudgetNanos; this.responseContentType = responseContentType;
    this.responseMaxBytes = responseMaxBytes; this.responseHeaders = responseHeaders;
  }

  /** {@code "POST /orders"}. */
  public String key() { return method + " " + path; }

  public String method() { return method; }

  public String path() { return path; }

  public Mode mode() { return mode; }

  public boolean opaque() { return opaque; }

  /** Cabeçalhos de resposta declarados que o proxy deve escrever (BK-G70). */
  public Map<String, String> responseHeaders() { return responseHeaders; }

  /** Segmentos crus casam com o modelo? {@code {nome}} casa um segmento não vazio. */
  boolean matchesPath(List<String> raw) {
    if (raw.size() != segments.size()) return false;
    for (int k = 0; k < raw.size(); k++) {
      String t = segments.get(k);
      if (t.startsWith("{") && t.endsWith("}")) { if (raw.get(k).isEmpty()) return false; }
      else if (!t.equals(raw.get(k))) return false;
    }
    return true;
  }

  int staticSegments() {
    int n = 0;
    for (String s : segments) if (!s.startsWith("{")) n++;
    return n;
  }
}
