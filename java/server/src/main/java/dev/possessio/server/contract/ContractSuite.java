// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

import dev.possessio.server.DeviceRecord;
import dev.possessio.server.Json;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Roda os casos de {@code spec/contract/validator-cases.json} contra um {@link Adapter}.
 * Uma implementação está conforme quando {@link Report#failures()} vem vazio.
 */
public final class ContractSuite {
  private ContractSuite() {}

  /** Resultado: número de casos e uma linha por divergência ({@code id: esperado ≠ obtido}). */
  public record Report(int cases, List<String> failures) {
    public Report {
      failures = List.copyOf(failures);
    }
  }

  public static Report run(String casesJson, Adapter adapter) {
    Map<String, Object> root = Json.parseObject(casesJson);
    List<String> failures = new ArrayList<>();
    List<Object> cases = list(root.get("cases"));
    for (Object o : cases) {
      Map<String, Object> c = map(o);
      String id = (String) c.get("id");
      List<Outcome> got = execute(c, adapter);
      String kind = (String) c.get("kind");
      if ("validator".equals(kind)) {
        List<Object> steps = list(c.get("steps"));
        for (int i = 0; i < steps.size(); i++) {
          compare(steps.size() > 1 ? id + "#" + (i + 1) : id, "jkt", map(map(steps.get(i)).get("expect")), got.get(i), failures);
        }
      } else {
        compare(id, "binding".equals(kind) ? "result" : "deviceId", map(c.get("expect")), got.get(0), failures);
      }
    }
    return new Report(cases.size(), failures);
  }

  /** Executa um caso (já decodificado) e devolve um resultado por passo. Usado também pelo adaptador de linha de comando. */
  public static List<Outcome> execute(Map<String, Object> c, Adapter adapter) {
    String kind = (String) c.get("kind");
    if ("binding".equals(kind)) {
      Map<String, Object> in = map(c.get("input"));
      return List.of(adapter.binding(in.get("cnf") == null ? null : map(in.get("cnf")), str(in, "scheme"), str(in, "proofJkt"), str(in, "presentedX5t")));
    }
    if ("device".equals(kind)) {
      Map<String, Object> in = map(c.get("input"));
      DeviceRecord d = in.get("device") == null ? null : record(map(in.get("device")));
      return List.of(adapter.device(d, str(in, "subject"), str(in, "proofJkt"), str(in, "presentedX5t")));
    }
    if (!"validator".equals(kind)) return List.of(Outcome.rejected("UNKNOWN_CASE_KIND"));
    return runValidator(c, adapter);
  }

  private static List<Outcome> runValidator(Map<String, Object> c, Adapter adapter) {
    List<Outcome> out = new ArrayList<>();
    Map<String, Object> cfg = map(c.get("config"));
    HashSet<String> nonces = new HashSet<>();
    for (Object n : list(cfg.get("nonces"))) nonces.add((String) n);
    List<String> algs = new ArrayList<>();
    if (cfg.get("algs") != null) for (Object a : list(cfg.get("algs"))) algs.add((String) a);
    ValidatorSession session = adapter.newValidator(new ValidatorConfig(num(cfg, "now"), num(cfg, "maxAge"),
        num(cfg, "skew"), Boolean.TRUE.equals(cfg.get("requireNonce")), nonces, algs));
    List<Object> steps = list(c.get("steps"));
    for (int i = 0; i < steps.size(); i++) {
      Map<String, Object> step = map(steps.get(i));
      Map<String, Object> r = map(step.get("request"));
      List<String> dpop = new ArrayList<>();
      for (Object h : list(r.get("dpop"))) dpop.add((String) h);
      Outcome got;
      try {
        got = session.validate(new StepRequest(dpop, str(r, "method"), str(r, "htu"), str(r, "accessToken"), str(r, "expectedJkt")));
      } catch (RuntimeException e) {
        got = Outcome.rejected("EXCEPTION " + e.getClass().getSimpleName());
      }
      out.add(got);
    }
    return out;
  }

  private static void compare(String id, String valueKey, Map<String, Object> expect, Outcome got, List<String> failures) {
    boolean ok = Boolean.TRUE.equals(expect.get("ok"));
    String want = ok ? "aceito " + expect.get(valueKey) : "recusado " + expect.get("reason");
    String have = got == null ? "nada" : got.ok() ? "aceito " + got.value() : "recusado " + got.reason();
    boolean match = got != null && got.ok() == ok
        && (ok ? Objects.equals(expect.get(valueKey), got.value()) : Objects.equals(expect.get("reason"), got.reason()));
    if (!match) failures.add(id + ": esperado " + want + ", obtido " + have);
  }

  private static DeviceRecord record(Map<String, Object> d) {
    HashSet<String> jkts = new HashSet<>();
    for (Object k : list(d.get("registeredJkts"))) jkts.add((String) k);
    return new DeviceRecord(str(d, "deviceId"), str(d, "subject"), jkts, Optional.ofNullable(str(d, "certificateX5t")),
        Boolean.TRUE.equals(d.get("active")));
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> map(Object o) { return (Map<String, Object>) o; }

  @SuppressWarnings("unchecked")
  private static List<Object> list(Object o) { return o == null ? List.of() : (List<Object>) o; }

  private static String str(Map<String, Object> m, String k) { return (String) m.get(k); }

  private static long num(Map<String, Object> m, String k) { return ((Number) m.get(k)).longValue(); }
}
