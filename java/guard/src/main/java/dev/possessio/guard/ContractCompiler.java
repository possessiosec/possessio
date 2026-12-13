// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Compila a forma intermediária {@code possessio-guard/1} (JSON) num {@link ContractSet} (BK-G10, BK-G11). A
 * linguagem é declarativa: sem laços, funções, rede ou relógio; padrões em tempo linear com custo checado aqui;
 * CEL ainda não suportado (recusado). Qualquer chave desconhecida, modo, formato ou limite inválido recusa o
 * contrato inteiro (falha fechada).
 */
public final class ContractCompiler {
  public static final String FORMAT = "possessio-guard/1";
  static final int DEFAULT_MAX_BODY = 1024 * 1024;
  static final int DEFAULT_MAX_DEPTH = 16;
  static final long DEFAULT_PATTERN_COST = 50_000_000L;
  static final int MAX_TARGET_LENGTH = 8192;
  static final Set<String> METHODS = Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS");
  static final String JSON = "application/json";
  static final String FORM = "application/x-www-form-urlencoded";
  private static final Set<String> APP_KEYS = Set.of("format", "application", "release", "contract_set", "mode", "routes", "pattern_cost_budget");
  private static final Set<String> ROUTE_KEYS = Set.of("method", "path", "content_type", "body", "max_body_bytes", "max_depth",
      "path_params", "query", "mode", "latency_budget_ms", "response", "owner", "expires_at");
  private static final LinearRegex SEGMENT = LinearRegex.compile("[A-Za-z0-9._~-]+|\\{[a-z_][a-z0-9_]{0,31}\\}");

  private ContractCompiler() {}

  public static ContractSet compile(byte[] intermediate) {
    Object root;
    try {
      root = StrictJson.parse(intermediate);
    } catch (AmbiguousInputException e) {
      throw new CompileException("intermediate form is not strict JSON: " + e.type());
    }
    return compileTree(root);
  }

  @SuppressWarnings("unchecked")
  static ContractSet compileTree(Object root) {
    List<String> errors = new ArrayList<>();
    if (!(root instanceof Map)) throw new CompileException("intermediate form must be an object");
    Map<String, Object> app = (Map<String, Object>) root;
    for (String k : app.keySet()) if (!APP_KEYS.contains(k)) errors.add("unknown key " + k);
    if (!FORMAT.equals(app.get("format"))) errors.add("format must be " + FORMAT);
    String application = str(app.get("application"), "application", errors);
    String release = str(app.get("release"), "release", errors);
    Object cs = app.get("contract_set");
    if (!"complete".equals(cs) && !"partial".equals(cs)) errors.add("contract_set must be complete or partial");
    Mode appMode = mode(app.getOrDefault("mode", "enforce"), "mode", errors);
    long cost = DEFAULT_PATTERN_COST;
    if (app.containsKey("pattern_cost_budget")) {
      Object c = app.get("pattern_cost_budget");
      if (c instanceof Long l && l > 0) cost = l; else errors.add("pattern_cost_budget must be positive");
    }
    List<RouteContract> routes = new ArrayList<>();
    List<Map<String, Object>> normalized = new ArrayList<>();
    Set<String> keys = new LinkedHashSet<>();
    Object rs = app.get("routes");
    if (!(rs instanceof List)) {
      errors.add("routes must be a list");
    } else {
      for (Object o : (List<Object>) rs) {
        if (!(o instanceof Map)) { errors.add("route must be an object"); continue; }
        RouteContract r = route((Map<String, Object>) o, appMode, cost, errors);
        if (r == null) continue;
        if (!keys.add(r.key())) errors.add(r.key() + ": duplicate route");
        routes.add(r);
        normalized.add(normalize((Map<String, Object>) o));
      }
    }
    if (!errors.isEmpty()) throw CompileException.of(errors);
    routes.sort(Comparator.comparing(RouteContract::key));
    normalized.sort(Comparator.comparing(m -> m.get("method") + " " + m.get("path")));
    Map<String, Object> canon = new LinkedHashMap<>(app);
    canon.put("routes", normalized);
    canon.putIfAbsent("mode", "enforce");
    return new ContractSet(application, release, "complete".equals(cs), appMode, routes, CanonicalJson.write(canon));
  }

  @SuppressWarnings("unchecked")
  private static RouteContract route(Map<String, Object> m, Mode appMode, long cost, List<String> errors) {
    String method = String.valueOf(m.get("method"));
    String path = String.valueOf(m.get("path"));
    String where = method + " " + path;
    int before = errors.size();
    for (String k : m.keySet()) if (!ROUTE_KEYS.contains(k)) errors.add(where + ": unknown key " + k);
    if (!METHODS.contains(method)) errors.add(where + ": bad method");
    List<String> params = new ArrayList<>();
    if (!path.startsWith("/")) {
      errors.add(where + ": path must start with /");
    } else if (!path.equals("/")) {
      for (String seg : path.substring(1).split("/", -1)) {
        if (!SEGMENT.matches(seg)) errors.add(where + ": bad path segment");
        else if (seg.startsWith("{")) params.add(seg.substring(1, seg.length() - 1));
      }
    }
    int maxBody = m.containsKey("max_body_bytes") ? posInt(m.get("max_body_bytes"), where + ": max_body_bytes", errors) : DEFAULT_MAX_BODY;
    int maxDepth = m.containsKey("max_depth") ? posInt(m.get("max_depth"), where + ": max_depth", errors) : DEFAULT_MAX_DEPTH;
    Mode mode = mode(m.getOrDefault("mode", appMode.wire()), where + ": mode", errors);
    Object ctObj = m.get("content_type");
    String ct = null;
    if (ctObj != null) {
      if (!(ctObj instanceof String s) || s.contains(";") || !s.equals(s.toLowerCase(java.util.Locale.ROOT))) errors.add(where + ": bad content_type");
      else ct = s;
    }
    if (ct != null && ct.startsWith("multipart/")) errors.add(where + ": multipart bodies are not supported yet (BK-G23)");
    boolean opaque = "opaque".equals(m.get("body"));
    Schema body = null;
    if (m.containsKey("body") && !opaque) {
      if (ct == null) errors.add(where + ": body needs content_type");
      else if (!ct.equals(JSON) && !ct.equals(FORM)) errors.add(where + ": only JSON and form bodies have contracts; declare body: opaque");
      body = Schema.compile(m.get("body"), where + " body", errors, cost, maxBody);
      if (body != null && ct != null && ct.equals(FORM) && !flat(body)) errors.add(where + ": form body must be a flat object");
      if (body != null && ct != null && ct.equals(FORM) && body.kind != Schema.Kind.OBJECT) errors.add(where + ": form body must be an object");
    } else if (ct != null && !opaque) {
      errors.add(where + ": content_type without body contract; declare body or body: opaque");
    }
    Map<String, Schema> pathParams = params(m.get("path_params"), where + " path_params", errors, cost, MAX_TARGET_LENGTH, false);
    if (!new LinkedHashSet<>(params).equals(pathParams.keySet())) errors.add(where + ": path_params must match the path template");
    Map<String, Schema> query = params(m.get("query"), where + " query", errors, cost, MAX_TARGET_LENGTH, true);
    Long budget = null;
    if (m.containsKey("latency_budget_ms")) budget = posInt(m.get("latency_budget_ms"), where + ": latency_budget_ms", errors) * 1_000_000L;
    String respCt = null;
    Long respMax = null;
    Map<String, String> respHeaders = Map.of();
    if (m.containsKey("response")) {
      Object ro = m.get("response");
      if (!(ro instanceof Map)) {
        errors.add(where + ": response must be an object");
      } else {
        Map<String, Object> r = (Map<String, Object>) ro;
        for (String k : r.keySet()) if (!Set.of("content_type", "max_bytes", "headers").contains(k)) errors.add(where + ": response: unknown key " + k);
        if (r.get("content_type") instanceof String s) respCt = s;
        if (r.containsKey("max_bytes")) respMax = (long) posInt(r.get("max_bytes"), where + ": response.max_bytes", errors);
        if (r.get("headers") instanceof Map<?, ?> hm) {
          Map<String, String> h = new LinkedHashMap<>();
          for (Map.Entry<?, ?> e : hm.entrySet()) {
            if (e.getValue() instanceof String v) h.put((String) e.getKey(), v);
            else errors.add(where + ": response header values must be strings");
          }
          respHeaders = Collections.unmodifiableMap(h);
        }
      }
    }
    if (errors.size() != before) return null;
    return new RouteContract(method, path, ct, opaque, body, pathParams, query, maxBody, maxDepth, mode, budget,
        respCt, respMax, respHeaders);
  }

  private static boolean flat(Schema s) {
    for (Schema p : s.properties.values()) {
      if (p.kind == Schema.Kind.OBJECT) return false;
      if (p.kind == Schema.Kind.ARRAY && (p.items.kind == Schema.Kind.OBJECT || p.items.kind == Schema.Kind.ARRAY)) return false;
    }
    return true;
  }

  private static Map<String, Schema> params(Object o, String where, List<String> errors, long cost, int bound, boolean arrays) {
    if (o == null) return Map.of();
    if (!(o instanceof Map<?, ?> m)) { errors.add(where + " must be an object"); return Map.of(); }
    Map<String, Schema> out = new LinkedHashMap<>();
    for (Map.Entry<?, ?> e : m.entrySet()) {
      Schema s = Schema.compile(e.getValue(), where + "/" + e.getKey(), errors, cost, bound);
      if (s == null) continue;
      boolean scalar = s.kind != Schema.Kind.OBJECT && s.kind != Schema.Kind.ARRAY;
      boolean arr = arrays && s.kind == Schema.Kind.ARRAY && s.items.kind != Schema.Kind.OBJECT && s.items.kind != Schema.Kind.ARRAY;
      if (!scalar && !arr) errors.add(where + "/" + e.getKey() + ": parameters are scalars" + (arrays ? " or arrays of scalars" : ""));
      out.put((String) e.getKey(), s);
    }
    return Collections.unmodifiableMap(out);
  }

  /** Ordena listas que são conjuntos ({@code required}, {@code enum}) para a forma canônica. */
  @SuppressWarnings("unchecked")
  private static Map<String, Object> normalize(Map<String, Object> m) {
    Map<String, Object> out = new LinkedHashMap<>();
    for (Map.Entry<String, Object> e : m.entrySet()) {
      Object v = e.getValue();
      if ((e.getKey().equals("required") || e.getKey().equals("enum")) && v instanceof List<?> l) {
        List<String> s = new ArrayList<>((List<String>) l);
        Collections.sort(s);
        v = s;
      } else if (v instanceof Map) {
        v = normalize((Map<String, Object>) v);
      }
      out.put(e.getKey(), v);
    }
    return out;
  }

  private static String str(Object o, String what, List<String> errors) {
    if (o instanceof String s && !s.isEmpty() && s.length() <= 128) return s;
    errors.add(what + " must be a non-empty string");
    return "";
  }

  private static Mode mode(Object o, String what, List<String> errors) {
    try {
      return Mode.parse(o);
    } catch (IllegalArgumentException e) {
      errors.add(what + " must be off, monitor or enforce");
      return Mode.ENFORCE;
    }
  }

  private static int posInt(Object o, String what, List<String> errors) {
    if (o instanceof Long l && l > 0 && l <= Integer.MAX_VALUE) return (int) (long) l;
    errors.add(what + " must be a positive integer");
    return 1;
  }
}
