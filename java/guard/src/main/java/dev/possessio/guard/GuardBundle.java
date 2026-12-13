// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Carga do pacote do guard dentro do pacote de política (BK-R12, BK-G81): sequência, tipo, contratos de uma
 * release na forma intermediária e patches com o modo em vigor. O tipo diz quem pode assinar:
 * {@code human} (pessoas; duas para alargar), {@code auto_promotion} (chave do plano de controle, só aperta,
 * BK-G65) e {@code auto_demotion} (chave do plano de controle, só volta a versão conhecida ou baixa modos,
 * BK-G33, BK-G66).
 */
public final class GuardBundle {
  public static final String FORMAT = "possessio-guard-bundle/1";

  public enum Kind {
    HUMAN, AUTO_PROMOTION, AUTO_DEMOTION;

    String wire() { return name().toLowerCase(java.util.Locale.ROOT); }
  }

  private GuardBundle() {}

  /** Monta a carga canônica, ainda sem assinatura. */
  public static SignedEnvelope build(long sequence, Kind kind, ContractSet contracts, List<VirtualPatch> patches) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("format", FORMAT);
    m.put("sequence", sequence);
    m.put("kind", kind.wire());
    m.put("contracts", StrictJson.parse(contracts.canonicalBytes()));
    List<Object> ps = new ArrayList<>();
    for (VirtualPatch p : patches) {
      if (p.retired) continue;
      @SuppressWarnings("unchecked") Map<String, Object> t = (Map<String, Object>) StrictJson.parse(p.canonicalBytes());
      t.put("mode", p.mode.wire());
      ps.add(t);
    }
    m.put("patches", ps);
    return SignedEnvelope.unsigned(CanonicalJson.write(m));
  }

  static byte[] withoutMode(VirtualPatch p) {
    @SuppressWarnings("unchecked") Map<String, Object> t = (Map<String, Object>) StrictJson.parse(p.canonicalBytes());
    t.remove("mode");
    return CanonicalJson.write(t);
  }

  @SuppressWarnings("unchecked")
  static byte[] withoutModes(ContractSet c) {
    Map<String, Object> t = (Map<String, Object>) StrictJson.parse(c.canonicalBytes());
    t.remove("mode");
    for (Object r : (List<Object>) t.get("routes")) ((Map<String, Object>) r).remove("mode");
    return CanonicalJson.write(t);
  }
}
