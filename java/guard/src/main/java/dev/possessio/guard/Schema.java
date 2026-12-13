// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Restrição de um campo na forma intermediária (BK-G10): tipo, formato, tamanho, faixa, enum, obrigatório,
 * nulidade; e, por mensagem, campos extras recusados por padrão, número de campos e tamanho de arrays.
 * Imutável depois de compilado.
 */
public final class Schema {
  public enum Kind { OBJECT, ARRAY, STRING, INTEGER, NUMBER, BOOLEAN }

  static final Set<String> KEYS = Set.of("type", "nullable", "min_length", "max_length", "pattern", "format", "enum",
      "minimum", "maximum", "items", "min_items", "max_items", "properties", "required", "additional_fields", "max_fields");

  final Kind kind;
  final boolean nullable;
  final Integer minLength, maxLength;
  final LinearRegex pattern;
  final String format;
  final List<String> enumValues;
  final BigDecimal minimum, maximum;
  final Schema items;
  final Integer minItems, maxItems;
  final Map<String, Schema> properties;
  final Set<String> required;
  final boolean additionalAllowed;
  final Integer maxFields;

  private Schema(Kind kind, boolean nullable, Integer minLength, Integer maxLength, LinearRegex pattern, String format,
      List<String> enumValues, BigDecimal minimum, BigDecimal maximum, Schema items, Integer minItems, Integer maxItems,
      Map<String, Schema> properties, Set<String> required, boolean additionalAllowed, Integer maxFields) {
    this.kind = kind; this.nullable = nullable; this.minLength = minLength; this.maxLength = maxLength;
    this.pattern = pattern; this.format = format; this.enumValues = enumValues; this.minimum = minimum;
    this.maximum = maximum; this.items = items; this.minItems = minItems; this.maxItems = maxItems;
    this.properties = properties; this.required = required; this.additionalAllowed = additionalAllowed;
    this.maxFields = maxFields;
  }

  public Kind kind() { return kind; }

  /** Compila um nó da forma intermediária; erros vão para {@code errors} com o caminho. */
  static Schema compile(Object node, String where, List<String> errors, long costBudget, int lengthBound) {
    if (!(node instanceof Map)) { errors.add(where + ": schema must be an object"); return null; }
    @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) node;
    if (m.containsKey("cel")) { errors.add(where + ": cel predicates are not supported by this guard version (BK-G11)"); return null; }
    for (String k : m.keySet()) if (!KEYS.contains(k)) errors.add(where + ": unknown key " + k);
    Kind kind;
    try {
      kind = Kind.valueOf(String.valueOf(m.get("type")).toUpperCase(java.util.Locale.ROOT));
    } catch (IllegalArgumentException e) {
      errors.add(where + ": bad type");
      return null;
    }
    boolean nullable = bool(m, "nullable", false, where, errors);
    Integer minLen = nat(m, "min_length", where, errors), maxLen = nat(m, "max_length", where, errors);
    Integer minItems = nat(m, "min_items", where, errors), maxItems = nat(m, "max_items", where, errors);
    Integer maxFields = nat(m, "max_fields", where, errors);
    if (minLen != null && maxLen != null && minLen > maxLen) errors.add(where + ": min_length > max_length");
    if (minItems != null && maxItems != null && minItems > maxItems) errors.add(where + ": min_items > max_items");
    BigDecimal min = num(m, "minimum", where, errors), max = num(m, "maximum", where, errors);
    if (min != null && max != null && min.compareTo(max) > 0) errors.add(where + ": minimum > maximum");
    LinearRegex pattern = null;
    if (m.containsKey("pattern")) {
      if (!(m.get("pattern") instanceof String p)) {
        errors.add(where + ": pattern must be a string");
      } else {
        try {
          pattern = LinearRegex.compile(p);
          long len = maxLen != null ? maxLen : lengthBound;
          long cost = pattern.states() * Math.max(1, len);
          if (cost > costBudget) errors.add(where + ": pattern cost " + cost + " exceeds the route budget " + costBudget);
        } catch (CompileException e) {
          errors.add(where + ": " + e.getMessage());
        }
      }
    }
    String format = null;
    if (m.containsKey("format")) {
      Object f = m.get("format");
      if (!(f instanceof String fs) || !Formats.KNOWN.contains(fs)) errors.add(where + ": unknown format");
      else format = fs;
    }
    List<String> enumValues = null;
    if (m.containsKey("enum")) {
      Object e = m.get("enum");
      if (!(e instanceof List<?> l) || l.isEmpty()) {
        errors.add(where + ": enum must be a non-empty list");
      } else {
        List<String> vs = new ArrayList<>();
        for (Object o : l) {
          if (!(o instanceof String s)) { errors.add(where + ": enum values must be strings"); break; }
          if (vs.contains(s)) errors.add(where + ": duplicate enum value");
          vs.add(s);
        }
        enumValues = List.copyOf(vs);
      }
    }
    Schema items = null;
    Map<String, Schema> props = Map.of();
    Set<String> required = Set.of();
    boolean additional = false;
    switch (kind) {
      case ARRAY:
        if (!m.containsKey("items")) errors.add(where + ": array needs items");
        else items = compile(m.get("items"), where + "/items", errors, costBudget, lengthBound);
        break;
      case OBJECT: {
        Map<String, Schema> p = new LinkedHashMap<>();
        Object pr = m.getOrDefault("properties", Map.of());
        if (!(pr instanceof Map<?, ?> pm)) {
          errors.add(where + ": properties must be an object");
        } else {
          for (Map.Entry<?, ?> e : pm.entrySet()) {
            Schema s = compile(e.getValue(), where + "/" + e.getKey(), errors, costBudget, lengthBound);
            if (s != null) p.put((String) e.getKey(), s);
          }
        }
        props = Collections.unmodifiableMap(p);
        Set<String> req = new LinkedHashSet<>();
        Object rq = m.getOrDefault("required", List.of());
        if (!(rq instanceof List<?> rl)) errors.add(where + ": required must be a list");
        else for (Object o : rl) {
          if (!(o instanceof String s) || !p.containsKey(s)) errors.add(where + ": required names an undeclared field");
          else req.add(s);
        }
        required = Collections.unmodifiableSet(req);
        Object af = m.getOrDefault("additional_fields", "deny");
        if ("allow".equals(af)) additional = true;
        else if (!"deny".equals(af)) errors.add(where + ": additional_fields must be deny or allow");
        break;
      }
      default:
        break;
    }
    checkApplicable(kind, m, where, errors);
    return new Schema(kind, nullable, minLen, maxLen, pattern, format, enumValues, min, max, items, minItems, maxItems,
        props, required, additional, maxFields);
  }

  private static void checkApplicable(Kind kind, Map<String, Object> m, String where, List<String> errors) {
    Set<String> allowed = new java.util.HashSet<>(Set.of("type", "nullable"));
    switch (kind) {
      case STRING: allowed.addAll(Set.of("min_length", "max_length", "pattern", "format", "enum")); break;
      case INTEGER: case NUMBER: allowed.addAll(Set.of("minimum", "maximum")); break;
      case ARRAY: allowed.addAll(Set.of("items", "min_items", "max_items")); break;
      case OBJECT: allowed.addAll(Set.of("properties", "required", "additional_fields", "max_fields")); break;
      default: break;
    }
    for (String k : m.keySet()) if (KEYS.contains(k) && !allowed.contains(k)) errors.add(where + ": " + k + " does not apply to " + kind);
  }

  private static boolean bool(Map<String, Object> m, String k, boolean def, String where, List<String> errors) {
    Object v = m.get(k);
    if (v == null) return def;
    if (!(v instanceof Boolean b)) { errors.add(where + ": " + k + " must be boolean"); return def; }
    return b;
  }

  static Integer nat(Map<String, Object> m, String k, String where, List<String> errors) {
    Object v = m.get(k);
    if (v == null) return null;
    if (!(v instanceof Long l) || l < 0 || l > Integer.MAX_VALUE) { errors.add(where + ": " + k + " must be a natural number"); return null; }
    return (int) (long) l;
  }

  private static BigDecimal num(Map<String, Object> m, String k, String where, List<String> errors) {
    Object v = m.get(k);
    if (v == null) return null;
    if (v instanceof Long l) return BigDecimal.valueOf(l);
    if (v instanceof BigDecimal d) return d;
    errors.add(where + ": " + k + " must be a number");
    return null;
  }

  // ---- validação ----

  /** Valida um valor JSON já lido; devolve a primeira violação ou {@code null}. */
  Violation validate(Object v, String path) {
    if (v == null) return nullable ? null : Violation.contract("null", path);
    switch (kind) {
      case OBJECT: {
        if (!(v instanceof Map<?, ?> m)) return Violation.contract("type", path);
        if (maxFields != null && m.size() > maxFields) return Violation.contract("max_fields", path);
        for (Object k : m.keySet()) if (!properties.containsKey(k) && !additionalAllowed) return Violation.contract("additional_field", path);
        for (String r : required) if (!m.containsKey(r)) return Violation.contract("required", child(path, r));
        for (Map.Entry<String, Schema> e : properties.entrySet()) {
          if (!m.containsKey(e.getKey())) continue;
          Violation x = e.getValue().validate(m.get(e.getKey()), child(path, e.getKey()));
          if (x != null) return x;
        }
        return null;
      }
      case ARRAY: {
        if (!(v instanceof List<?> l)) return Violation.contract("type", path);
        if (maxItems != null && l.size() > maxItems) return Violation.contract("max_items", path);
        if (minItems != null && l.size() < minItems) return Violation.contract("min_items", path);
        for (int k = 0; k < l.size(); k++) {
          Violation x = items.validate(l.get(k), child(path, String.valueOf(k)));
          if (x != null) return x;
        }
        return null;
      }
      case STRING:
        if (!(v instanceof String s)) return Violation.contract("type", path);
        return text(s, path);
      case INTEGER:
        if (!(v instanceof Long l)) return Violation.contract("type", path);
        return range(BigDecimal.valueOf(l), path);
      case NUMBER:
        if (v instanceof Long l) return range(BigDecimal.valueOf(l), path);
        if (v instanceof BigDecimal d) return range(d, path);
        return Violation.contract("type", path);
      case BOOLEAN:
        return v instanceof Boolean ? null : Violation.contract("type", path);
      default:
        throw new IllegalStateException();
    }
  }

  /** Valida um valor que chegou como texto (path, query, formulário) contra um schema escalar. */
  Violation validateText(String s, String path) {
    switch (kind) {
      case STRING: return text(s, path);
      case INTEGER:
        if (!s.matches("-?(0|[1-9][0-9]{0,15})")) return Violation.contract("type", path);
        long l = Long.parseLong(s);
        if (Math.abs(l) > StrictJson.MAX_SAFE) return Violation.contract("type", path);
        return range(BigDecimal.valueOf(l), path);
      case NUMBER:
        if (!s.matches("-?(0|[1-9][0-9]{0,15})(\\.[0-9]{1,16})?")) return Violation.contract("type", path);
        return range(new BigDecimal(s), path);
      case BOOLEAN:
        return s.equals("true") || s.equals("false") ? null : Violation.contract("type", path);
      default:
        return Violation.contract("type", path);
    }
  }

  private Violation text(String s, String path) {
    int len = s.codePointCount(0, s.length());
    if (maxLength != null && len > maxLength) return Violation.contract("max_length", path);
    if (minLength != null && len < minLength) return Violation.contract("min_length", path);
    if (enumValues != null && !enumValues.contains(s)) return Violation.contract("enum", path);
    if (format != null && !Formats.check(format, s)) return Violation.contract("format", path);
    if (pattern != null && !pattern.matches(s)) return Violation.contract("pattern", path);
    return null;
  }

  private Violation range(BigDecimal d, String path) {
    if (minimum != null && d.compareTo(minimum) < 0) return Violation.contract("range", path);
    if (maximum != null && d.compareTo(maximum) > 0) return Violation.contract("range", path);
    return null;
  }

  static String child(String path, String name) {
    String esc = name.replace("~", "~0").replace("/", "~1");
    return (path.equals("/") ? "" : path) + "/" + esc;
  }
}
