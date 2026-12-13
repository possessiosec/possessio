// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Patch virtual (BK-G30): regra assinada que <b>só restringe</b> uma rota de uma release (BK-G31). Ações:
 * {@code deny_match} (campo casa um padrão), {@code tighten} (restrição mais estreita num campo declarado),
 * {@code block_route} e {@code step_up}. Reescrever requisição ou resposta não é patch e não existe aqui.
 * Orçamentos ({@code budget}) ficam para o M11. Imutável; o ciclo de vida produz cópias
 * ({@link PatchLifecycle}).
 */
public final class VirtualPatch {
  public enum Action { DENY_MATCH, TIGHTEN, BLOCK_ROUTE, STEP_UP }

  static final Duration MAX_VALIDITY = Duration.ofDays(90);
  private static final Set<String> KEYS = Set.of("id", "reference", "target", "action", "match", "tighten", "mode", "owner",
      "issued_at", "expires_at", "fix_link", "demotion", "evidence");
  private static final Set<String> TIGHTEN_KEYS = Set.of("max_length", "min_length", "pattern", "format", "enum", "minimum",
      "maximum", "nullable", "max_items", "min_items");
  private static final LinearRegex ID = LinearRegex.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

  final String id;
  final String reference;
  final String application;
  final String release;
  final String route;
  final String field;
  final Action action;
  final LinearRegex matchPattern;
  final Schema tighten;
  final Integer tightenMaxItems, tightenMinItems;
  final Mode mode;
  final boolean retired;
  final String owner;
  final Instant issuedAt;
  final Instant expiresAt;
  final double refusalMultiple;
  final Instant observingSince;
  private final GuardRequest evidence;
  private final byte[] canonical;

  private VirtualPatch(String id, String reference, String application, String release, String route, String field,
      Action action, LinearRegex matchPattern, Schema tighten, Integer maxItems, Integer minItems, Mode mode,
      boolean retired, String owner, Instant issuedAt, Instant expiresAt, double refusalMultiple, Instant observingSince,
      GuardRequest evidence, byte[] canonical) {
    this.id = id; this.reference = reference; this.application = application; this.release = release;
    this.route = route; this.field = field; this.action = action; this.matchPattern = matchPattern;
    this.tighten = tighten; this.tightenMaxItems = maxItems; this.tightenMinItems = minItems; this.mode = mode;
    this.retired = retired; this.owner = owner; this.issuedAt = issuedAt; this.expiresAt = expiresAt;
    this.refusalMultiple = refusalMultiple; this.observingSince = observingSince; this.evidence = evidence;
    this.canonical = canonical;
  }

  public String id() { return id; }

  public String reference() { return reference; }

  public String owner() { return owner; }

  public Mode mode() { return mode; }

  public boolean retired() { return retired; }

  public Instant expiresAt() { return expiresAt; }

  public String route() { return route; }

  public String release() { return release; }

  public String application() { return application; }

  /** Requisição que reproduz o achado; tem de ser recusada (BK-G32). */
  public GuardRequest evidence() { return evidence; }

  /** Forma canônica do patch como foi compilado (estado de ciclo de vida fora dela). */
  public byte[] canonicalBytes() { return canonical.clone(); }

  VirtualPatch withMode(Mode m, boolean ret, Instant observing) {
    return new VirtualPatch(id, reference, application, release, route, field, action, matchPattern, tighten,
        tightenMaxItems, tightenMinItems, m, ret, owner, issuedAt, expiresAt, refusalMultiple, observing, evidence, canonical);
  }

  /** Mesmo patch forçado a {@code enforce}, para o CI (BK-G32). */
  VirtualPatch enforced() { return withMode(Mode.ENFORCE, false, observingSince); }

  /** Compila e checa que o patch só restringe o contrato da release alvo. */
  @SuppressWarnings("unchecked")
  public static VirtualPatch compile(byte[] json, ContractSet contracts) {
    Object root;
    try {
      root = StrictJson.parse(json);
    } catch (AmbiguousInputException e) {
      throw new CompileException("patch is not strict JSON: " + e.type());
    }
    if (!(root instanceof Map)) throw new CompileException("patch must be an object");
    Map<String, Object> m = (Map<String, Object>) root;
    List<String> errors = new ArrayList<>();
    for (String k : m.keySet()) if (!KEYS.contains(k)) errors.add("unknown key " + k);
    String id = text(m, "id", errors);
    if (!id.isEmpty() && !ID.matches(id)) errors.add("bad id");
    String reference = text(m, "reference", errors);
    String owner = text(m, "owner", errors);
    Action action = null;
    Object a = m.get("action");
    switch (String.valueOf(a)) {
      case "deny_match": action = Action.DENY_MATCH; break;
      case "tighten": action = Action.TIGHTEN; break;
      case "block_route": action = Action.BLOCK_ROUTE; break;
      case "step_up": action = Action.STEP_UP; break;
      case "budget": errors.add("budget patches arrive with flow and budgets (M11)"); break;
      default: errors.add("patches can only restrict: action " + a + " does not exist");
    }
    Mode mode = Mode.ENFORCE;
    try { mode = Mode.parse(m.getOrDefault("mode", "enforce")); } catch (IllegalArgumentException e) { errors.add("bad mode"); }
    if (mode == Mode.OFF) errors.add("a patch is monitor or enforce");
    Instant issued = instant(m, "issued_at", errors), expires = instant(m, "expires_at", errors);
    if (issued != null && expires != null) {
      if (!expires.isAfter(issued)) errors.add("expires_at must be after issued_at");
      if (Duration.between(issued, expires).compareTo(MAX_VALIDITY) > 0) errors.add("expiry above 90 days (BK-G30)");
    }
    double multiple = 3.0;
    if (m.get("demotion") instanceof Map<?, ?> dm) {
      Object rm = dm.get("refusal_multiple");
      if (rm instanceof Long l) multiple = l;
      else if (rm instanceof BigDecimal d) multiple = d.doubleValue();
      if (multiple <= 1.0) errors.add("refusal_multiple must be above 1");
    }
    String app = "", rel = "", routeKey = "", field = null;
    if (!(m.get("target") instanceof Map<?, ?> tm)) {
      errors.add("target must be an object");
    } else {
      app = String.valueOf(tm.get("application"));
      rel = String.valueOf(tm.get("release"));
      routeKey = String.valueOf(tm.get("route"));
      field = tm.get("field") == null ? null : String.valueOf(tm.get("field"));
      for (Object k : tm.keySet()) if (!Set.of("application", "release", "route", "field").contains(k)) errors.add("target: unknown key " + k);
    }
    if (!app.equals(contracts.application) || !rel.equals(contracts.release)) errors.add("target release is not the contract's release");
    RouteContract rc = contracts.route(routeKey);
    if (rc == null) errors.add("target route is not declared");
    Schema base = null;
    if (rc != null && field != null) {
      base = resolve(rc, field);
      if (base == null) errors.add("target field is not declared in the contract");
    }
    boolean needsField = action == Action.DENY_MATCH || action == Action.TIGHTEN;
    if (needsField && field == null) errors.add("action needs a target field");
    if (!needsField && field != null && action != null) errors.add("route-wide action takes no field");
    LinearRegex pattern = null;
    if (action == Action.DENY_MATCH) {
      if (m.get("match") instanceof Map<?, ?> mm && mm.get("pattern") instanceof String p && mm.size() == 1) {
        try { pattern = LinearRegex.compile(p); } catch (CompileException e) { errors.add("match " + e.getMessage()); }
        if (pattern != null && (long) pattern.states() * ContractCompiler.DEFAULT_MAX_BODY > ContractCompiler.DEFAULT_PATTERN_COST * 100) {
          errors.add("match pattern cost above budget");
        }
      } else {
        errors.add("deny_match needs match.pattern");
      }
    } else if (m.containsKey("match")) {
      errors.add("match only applies to deny_match");
    }
    Schema tight = null;
    Integer maxItems = null, minItems = null;
    if (action == Action.TIGHTEN) {
      if (!(m.get("tighten") instanceof Map<?, ?> tmap) || tmap.isEmpty()) {
        errors.add("tighten needs constraints");
      } else if (base != null) {
        Map<String, Object> t = (Map<String, Object>) tmap;
        restrictOnly(base, t, errors);
        if (base.kind == Schema.Kind.ARRAY) {
          maxItems = Schema.nat(t, "max_items", "tighten", errors);
          minItems = Schema.nat(t, "min_items", "tighten", errors);
        } else if (errors.isEmpty()) {
          Map<String, Object> s = new LinkedHashMap<>(t);
          s.put("type", base.kind.name().toLowerCase(java.util.Locale.ROOT));
          tight = Schema.compile(s, "tighten", errors, ContractCompiler.DEFAULT_PATTERN_COST, rc.maxBodyBytes);
        }
      }
    } else if (m.containsKey("tighten")) {
      errors.add("tighten only applies to action tighten");
    }
    GuardRequest ev = evidence(m.get("evidence"), errors);
    if (!errors.isEmpty()) throw CompileException.of(errors);
    return new VirtualPatch(id, reference, app, rel, routeKey, field, action, pattern, tight, maxItems, minItems, mode,
        false, owner, issued, expires, multiple, null, ev, CanonicalJson.write(m));
  }

  /** BK-G31: cada restrição tem de ser igual ou mais estreita que a do contrato. */
  private static void restrictOnly(Schema base, Map<String, Object> t, List<String> errors) {
    for (String k : t.keySet()) {
      if (!TIGHTEN_KEYS.contains(k)) { errors.add("patches can only restrict: " + k + " cannot be tightened"); continue; }
      Object v = t.get(k);
      boolean string = base.kind == Schema.Kind.STRING, numeric = base.kind == Schema.Kind.INTEGER || base.kind == Schema.Kind.NUMBER;
      boolean array = base.kind == Schema.Kind.ARRAY;
      boolean applies = switch (k) {
        case "max_length", "min_length", "pattern", "format", "enum" -> string;
        case "minimum", "maximum" -> numeric;
        case "max_items", "min_items" -> array;
        default -> true;
      };
      if (!applies) { errors.add("patches can only restrict: " + k + " does not apply to " + base.kind); continue; }
      switch (k) {
        case "max_length": if (!(v instanceof Long l) || (base.maxLength != null && l > base.maxLength)) errors.add("patches can only restrict: max_length wider than the contract"); break;
        case "min_length": if (!(v instanceof Long l) || (base.minLength != null && l < base.minLength)) errors.add("patches can only restrict: min_length wider than the contract"); break;
        case "max_items": if (!(v instanceof Long l) || (base.maxItems != null && l > base.maxItems)) errors.add("patches can only restrict: max_items wider than the contract"); break;
        case "min_items": if (!(v instanceof Long l) || (base.minItems != null && l < base.minItems)) errors.add("patches can only restrict: min_items wider than the contract"); break;
        case "nullable": if (!Boolean.FALSE.equals(v)) errors.add("patches can only restrict: nullable can only become false"); break;
        case "maximum": { BigDecimal d = dec(v); if (d == null || (base.maximum != null && d.compareTo(base.maximum) > 0)) errors.add("patches can only restrict: maximum wider than the contract"); break; }
        case "minimum": { BigDecimal d = dec(v); if (d == null || (base.minimum != null && d.compareTo(base.minimum) < 0)) errors.add("patches can only restrict: minimum wider than the contract"); break; }
        case "enum":
          if (!(v instanceof List<?> l) || (base.enumValues != null && !base.enumValues.containsAll(l))) errors.add("patches can only restrict: enum has values outside the contract");
          break;
        default: break; // pattern e format somam uma condição: sempre mais estreito
      }
    }
  }

  private static BigDecimal dec(Object v) {
    if (v instanceof Long l) return BigDecimal.valueOf(l);
    if (v instanceof BigDecimal d) return d;
    return null;
  }

  /** {@code /a/b}, {@code /tags/*}, {@code query:nome}, {@code path:nome}. */
  static Schema resolve(RouteContract rc, String field) {
    if (field.startsWith("query:")) return rc.query.get(field.substring(6));
    if (field.startsWith("path:")) return rc.pathParams.get(field.substring(5));
    if (!field.startsWith("/") || rc.body == null) return null;
    Schema s = rc.body;
    for (String part : field.substring(1).split("/", -1)) {
      if (s.kind == Schema.Kind.OBJECT) s = s.properties.get(part.replace("~1", "/").replace("~0", "~"));
      else if (s.kind == Schema.Kind.ARRAY && part.equals("*")) s = s.items;
      else return null;
      if (s == null) return null;
    }
    return s;
  }

  @SuppressWarnings("unchecked")
  private static GuardRequest evidence(Object o, List<String> errors) {
    if (!(o instanceof Map)) { errors.add("evidence is required (BK-G30)"); return null; }
    Map<String, Object> e = (Map<String, Object>) o;
    if (!(e.get("method") instanceof String method) || !(e.get("target") instanceof String target)) {
      errors.add("evidence needs method and target");
      return null;
    }
    GuardRequest.Builder b = GuardRequest.builder(method, target);
    if (e.get("headers") instanceof List<?> hs) {
      for (Object h : hs) {
        if (h instanceof List<?> kv && kv.size() == 2 && kv.get(0) instanceof String k && kv.get(1) instanceof String v) b.header(k, v);
        else errors.add("evidence header must be [name, value]");
      }
    }
    if (e.get("body") instanceof String s) b.body(s.getBytes(StandardCharsets.UTF_8));
    if (e.get("body_hex") instanceof String s) b.body(HexFormat.of().parseHex(s));
    return b.build();
  }

  private static String text(Map<String, Object> m, String k, List<String> errors) {
    if (m.get(k) instanceof String s && !s.isBlank()) return s;
    errors.add(k + " is required");
    return "";
  }

  private static Instant instant(Map<String, Object> m, String k, List<String> errors) {
    try {
      return Instant.parse(String.valueOf(m.get(k)));
    } catch (DateTimeParseException e) {
      errors.add(k + " must be an RFC 3339 UTC instant");
      return null;
    }
  }

  // ---- avaliação ----

  boolean appliesTo(ContractSet c, RouteContract r) {
    return !retired && application.equals(c.application) && release.equals(c.release) && route.equals(r.key());
  }

  /** O patch olha um campo do corpo (não {@code query:} nem {@code path:}, nem a rota inteira). */
  boolean readsBody() {
    return action != Action.BLOCK_ROUTE && action != Action.STEP_UP && field != null && field.startsWith("/");
  }

  /** {@code true} se a requisição cai no patch. Valores são lidos aqui e nunca saem. */
  boolean hits(Object jsonBody, List<Map.Entry<String, String>> form, List<Map.Entry<String, String>> query,
      Map<String, String> pathParams) {
    if (action == Action.BLOCK_ROUTE || action == Action.STEP_UP) return true;
    List<Object> values = new ArrayList<>();
    if (field.startsWith("query:")) {
      String n = field.substring(6);
      for (Map.Entry<String, String> p : query) if (p.getKey().equals(n)) values.add(p.getValue());
    } else if (field.startsWith("path:")) {
      String v = pathParams.get(field.substring(5));
      if (v != null) values.add(v);
    } else if (form != null) {
      String n = field.substring(1);
      for (Map.Entry<String, String> p : form) if (p.getKey().equals(n)) values.add(p.getValue());
    } else if (jsonBody != null) {
      collect(jsonBody, field.substring(1).split("/", -1), 0, values);
    }
    boolean text = jsonBody == null || field.startsWith("query:") || field.startsWith("path:");
    for (Object v : values) if (hit(v, text)) return true;
    return false;
  }

  private static void collect(Object node, String[] parts, int k, List<Object> out) {
    if (k == parts.length) { out.add(node); return; }
    String part = parts[k];
    if (node instanceof Map<?, ?> m) {
      String key = part.replace("~1", "/").replace("~0", "~");
      if (m.containsKey(key)) collect(m.get(key), parts, k + 1, out);
    } else if (node instanceof List<?> l && part.equals("*")) {
      for (Object o : l) collect(o, parts, k + 1, out);
    }
  }

  private boolean hit(Object v, boolean text) {
    if (action == Action.DENY_MATCH) {
      if (v == null) return false;
      String s = v instanceof BigDecimal d ? d.toPlainString() : String.valueOf(v);
      return matchPattern.matches(s);
    }
    if (tighten == null) {
      if (!(v instanceof List<?> l)) return false;
      return (tightenMaxItems != null && l.size() > tightenMaxItems) || (tightenMinItems != null && l.size() < tightenMinItems);
    }
    if (text && v instanceof String s) return tighten.validateText(s, "") != null;
    return tighten.validate(v, "") != null;
  }

  Violation violation() {
    return switch (action) {
      case BLOCK_ROUTE -> new Violation("virtual_patch", 403, id, "");
      case STEP_UP -> new Violation("step_up_required", 401, id, "");
      default -> new Violation("virtual_patch", 400, id, field);
    };
  }

  @Override
  public String toString() { return "VirtualPatch[" + id + ", " + action + ", " + mode + (retired ? ", retired" : "") + "]"; }
}
