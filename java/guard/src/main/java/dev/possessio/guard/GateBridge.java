// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Ponte neutra com o {@code DecisionExtension} do {@code possessio-gate}, sem depender do módulo do gate. O
 * gate chama o guard depois de identidade e posse (BK-E21) e impõe que a extensão só restrinja; esta ponte
 * aplica a mesma regra do lado do guard. Exemplo de extensão no gate:
 *
 * <pre>{@code
 * public Decision review(GateContext ctx, Decision proposed) {
 *   CheckRequest q = ctx.request();
 *   GuardRequest r = GateBridge.fromGate(q.method(), q.rawPath(), q.headers(), Optional.empty());
 *   dev.possessio.guard.Decision g = guard.evaluate(r);
 *   if (GateBridge.forwards(proposed.forwards(), g)) return proposed;
 *   if (!proposed.forwards()) return proposed;
 *   return deny(g.status(), GateBridge.gateReason(g), GateBridge.responseBody(g));
 * }
 * }</pre>
 */
public final class GateBridge {
  private GateBridge() {}

  /**
   * Converte o pedido do gate. Sem corpo ({@code Optional.empty()}), o adaptador não tem acesso ao corpo e o
   * guard aplica só cabeçalhos, caminho, query e tamanho declarado.
   */
  public static GuardRequest fromGate(String method, String rawPath, Map<String, List<String>> headers, Optional<byte[]> body) {
    GuardRequest.Builder b = GuardRequest.builder(method, rawPath);
    for (Map.Entry<String, List<String>> e : headers.entrySet()) for (String v : e.getValue()) b.header(e.getKey(), v);
    if (body.isPresent()) b.body(body.get());
    else b.headersOnly();
    return b.build();
  }

  /** Só repassa se o gate já repassaria e o guard também (só restringe). */
  public static boolean forwards(boolean proposedForwards, Decision guard) { return proposedForwards && guard.forwards(); }

  /** Motivo tipado no formato {@code <etapa>.<motivo>} do gate. */
  public static String gateReason(Decision d) { return d.reason() == null ? null : "guard." + d.reason(); }

  /** Corpo JSON da recusa: motivo, tipo e caminho; nunca o valor (BK-G14). */
  public static String responseBody(Decision d) {
    StringBuilder sb = new StringBuilder("{\"error\":").append(q(d.reason()));
    if (d.violation() != null) sb.append(",\"violation\":").append(q(d.violation()));
    if (d.fieldPath() != null && !d.fieldPath().isEmpty()) sb.append(",\"field\":").append(q(d.fieldPath()));
    return sb.append('}').toString();
  }

  private static String q(String s) {
    return s == null ? "null" : new String(CanonicalJson.write(s), java.nio.charset.StandardCharsets.UTF_8);
  }
}
