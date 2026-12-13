// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Leitura de achados: SARIF 2.1.0 (ferramentas estáticas e dinâmicas) e JSON de pentest documentado (BK-G82). */
public final class Findings {
  public static final String PENTEST_FORMAT = "possessio-pentest/1";

  private Findings() {}

  /**
   * {@code {"format":"possessio-pentest/1","findings":[{"reference","expected":"refuse","request":{"method",
   * "target","headers":[[n,v]],"body"|"body_hex"}}]}}.
   */
  @SuppressWarnings("unchecked")
  public static List<Finding> fromPentest(byte[] json) {
    Map<String, Object> m = object(json);
    if (!PENTEST_FORMAT.equals(m.get("format"))) throw new CompileException("format must be " + PENTEST_FORMAT);
    List<Finding> out = new ArrayList<>();
    if (!(m.get("findings") instanceof List<?> fs)) throw new CompileException("findings must be a list");
    for (Object o : fs) {
      if (!(o instanceof Map<?, ?> f)) throw new CompileException("finding must be an object");
      if (!(f.get("reference") instanceof String ref) || !"refuse".equals(f.get("expected"))) throw new CompileException("finding needs reference and expected: refuse");
      if (!(f.get("request") instanceof Map<?, ?> rq) || !(rq.get("method") instanceof String method) || !(rq.get("target") instanceof String target)) {
        throw new CompileException("finding needs request.method and request.target");
      }
      GuardRequest.Builder b = GuardRequest.builder(method, target);
      if (rq.get("headers") instanceof List<?> hs) {
        for (Object h : hs) {
          if (h instanceof List<?> kv && kv.size() == 2 && kv.get(0) instanceof String k && kv.get(1) instanceof String v) b.header(k, v);
          else throw new CompileException("header must be [name, value]");
        }
      }
      if (rq.get("body") instanceof String s) b.body(s.getBytes(StandardCharsets.UTF_8));
      if (rq.get("body_hex") instanceof String s) b.body(HexFormat.of().parseHex(s));
      out.add(new Finding(ref, target.split("\\?", 2)[0], Optional.of(b.build())));
    }
    return out;
  }

  /** SARIF 2.1.0: {@code ruleId} e a URI do primeiro local de cada resultado; nada mais é lido. */
  public static List<Finding> fromSarif(byte[] json) {
    Map<String, Object> m = object(json);
    if (!"2.1.0".equals(m.get("version"))) throw new CompileException("only SARIF 2.1.0 is supported");
    List<Finding> out = new ArrayList<>();
    if (!(m.get("runs") instanceof List<?> runs)) throw new CompileException("runs must be a list");
    for (Object run : runs) {
      if (!(run instanceof Map<?, ?> r) || !(r.get("results") instanceof List<?> results)) continue;
      for (Object res : results) {
        if (!(res instanceof Map<?, ?> x) || !(x.get("ruleId") instanceof String rule)) continue;
        String uri = "";
        if (x.get("locations") instanceof List<?> locs && !locs.isEmpty() && locs.get(0) instanceof Map<?, ?> l0
            && l0.get("physicalLocation") instanceof Map<?, ?> pl && pl.get("artifactLocation") instanceof Map<?, ?> al
            && al.get("uri") instanceof String u) uri = u;
        out.add(new Finding(rule, uri, Optional.empty()));
      }
    }
    return out;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> object(byte[] json) {
    Object root;
    try {
      root = StrictJson.parse(json);
    } catch (AmbiguousInputException e) {
      throw new CompileException("findings are not strict JSON");
    }
    if (!(root instanceof Map)) throw new CompileException("findings must be an object");
    return (Map<String, Object>) root;
  }
}
