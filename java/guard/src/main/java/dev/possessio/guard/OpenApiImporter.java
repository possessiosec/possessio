// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Importa um documento OpenAPI 3.0 ou 3.1 (em JSON) para a forma intermediária {@code possessio-guard/1}
 * (BK-G10). Só referências locais ({@code #/...}), sem ciclos. Composição ({@code oneOf}, {@code anyOf},
 * {@code allOf}, {@code not}), {@code patternProperties}, {@code additionalProperties} com schema e mais de um
 * tipo de conteúdo por operação são recusados: o contrato tem de ser positivo e sem interpretação dupla.
 * Objeto sem {@code additionalProperties} vira {@code additional_fields: deny}.
 */
public final class OpenApiImporter {
  /** Identidade da release e modo inicial do contrato importado. */
  public record Options(String application, String release, boolean complete, String mode) {}

  private static final Set<String> ANNOTATIONS = Set.of("description", "title", "example", "examples", "default",
      "readOnly", "writeOnly", "deprecated", "xml", "externalDocs", "$comment");
  private static final Set<String> REFUSED = Set.of("oneOf", "anyOf", "allOf", "not", "patternProperties",
      "dependentSchemas", "if", "then", "else", "discriminator", "unevaluatedProperties", "prefixItems", "const");
  private static final Set<String> METHODS = Set.of("get", "head", "post", "put", "patch", "delete", "options");

  private final Map<String, Object> doc;
  private final List<String> errors = new ArrayList<>();
  private final Deque<String> refStack = new ArrayDeque<>();

  private OpenApiImporter(Map<String, Object> doc) { this.doc = doc; }

  /** @return bytes canônicos da forma intermediária. @throws CompileException se algo não puder ser expresso. */
  @SuppressWarnings("unchecked")
  public static byte[] toIntermediate(byte[] openApiJson, Options o) {
    Object root;
    try {
      root = StrictJson.parse(openApiJson);
    } catch (AmbiguousInputException e) {
      throw new CompileException("OpenAPI document is not strict JSON: " + e.type());
    }
    if (!(root instanceof Map)) throw new CompileException("OpenAPI document must be an object");
    OpenApiImporter imp = new OpenApiImporter((Map<String, Object>) root);
    Map<String, Object> ir = imp.convert(o);
    if (!imp.errors.isEmpty()) throw CompileException.of(imp.errors);
    return ContractCompiler.compileTree(ir).canonicalBytes();
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> convert(Options o) {
    Object v = doc.get("openapi");
    if (!(v instanceof String s) || !(s.startsWith("3.0.") || s.startsWith("3.1."))) errors.add("only OpenAPI 3.0 and 3.1 are supported");
    List<Object> routes = new ArrayList<>();
    Object paths = doc.get("paths");
    if (paths instanceof Map<?, ?> pm) {
      for (Map.Entry<?, ?> pe : pm.entrySet()) {
        String path = (String) pe.getKey();
        Map<String, Object> item = (Map<String, Object>) deref(pe.getValue(), "paths" + path);
        if (item == null) continue;
        List<Object> shared = (List<Object>) item.getOrDefault("parameters", List.of());
        for (Map.Entry<String, Object> op : item.entrySet()) {
          if (!METHODS.contains(op.getKey())) continue;
          Map<String, Object> r = operation(path, op.getKey().toUpperCase(Locale.ROOT), (Map<String, Object>) deref(op.getValue(), path), shared, o);
          if (r != null) routes.add(r);
        }
      }
    } else {
      errors.add("paths must be an object");
    }
    Map<String, Object> ir = new LinkedHashMap<>();
    ir.put("format", ContractCompiler.FORMAT);
    ir.put("application", o.application());
    ir.put("release", o.release());
    ir.put("contract_set", o.complete() ? "complete" : "partial");
    ir.put("mode", o.mode());
    ir.put("routes", routes);
    return ir;
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> operation(String path, String method, Map<String, Object> op, List<Object> shared, Options o) {
    if (op == null) return null;
    String where = method + " " + path;
    Map<String, Object> r = new LinkedHashMap<>();
    r.put("method", method);
    r.put("path", path);
    Map<String, Object> pathParams = new LinkedHashMap<>(), query = new LinkedHashMap<>();
    List<Object> params = new ArrayList<>(shared);
    params.addAll((List<Object>) op.getOrDefault("parameters", List.of()));
    for (Object po : params) {
      Map<String, Object> p = (Map<String, Object>) deref(po, where);
      if (p == null) continue;
      String in = String.valueOf(p.get("in")), name = String.valueOf(p.get("name"));
      if (!in.equals("path") && !in.equals("query")) continue; // cabeçalhos e cookies ficam com o gate
      Object s = schema(p.get("schema"), where + " parameter " + name);
      if (s == null) continue;
      (in.equals("path") ? pathParams : query).put(name, s);
    }
    if (!pathParams.isEmpty()) r.put("path_params", pathParams);
    if (!query.isEmpty()) r.put("query", query);
    Object rbo = op.get("requestBody");
    if (rbo != null) {
      Map<String, Object> rb = (Map<String, Object>) deref(rbo, where);
      Map<String, Object> content = rb == null ? Map.of() : (Map<String, Object>) rb.getOrDefault("content", Map.of());
      if (content.size() != 1) {
        errors.add(where + ": exactly one request content type per operation is supported");
      } else {
        Map.Entry<String, Object> c = content.entrySet().iterator().next();
        String ct = c.getKey().toLowerCase(Locale.ROOT);
        r.put("content_type", ct);
        Map<String, Object> media = (Map<String, Object>) c.getValue();
        if (ct.equals(ContractCompiler.JSON) || ct.equals(ContractCompiler.FORM)) {
          Object s = schema(media.get("schema"), where + " body");
          if (s != null) r.put("body", s);
        } else if (ct.startsWith("multipart/")) {
          errors.add(where + ": multipart bodies are not supported yet (BK-G23)");
        } else {
          r.put("body", "opaque");
        }
      }
    }
    Object x = op.get("x-possessio-mode");
    if (x != null) r.put("mode", x);
    return r;
  }

  @SuppressWarnings("unchecked")
  private Object deref(Object node, String where) {
    if (!(node instanceof Map)) { errors.add(where + ": expected an object"); return null; }
    Map<String, Object> m = (Map<String, Object>) node;
    Object ref = m.get("$ref");
    if (ref == null) return m;
    if (!(ref instanceof String rs) || !rs.startsWith("#/")) { errors.add(where + ": only local $ref is supported"); return null; }
    if (refStack.contains(rs)) { errors.add(where + ": cyclic $ref " + rs); return null; }
    Object cur = doc;
    for (String part : rs.substring(2).split("/")) {
      String key = part.replace("~1", "/").replace("~0", "~");
      if (!(cur instanceof Map<?, ?> cm) || !cm.containsKey(key)) { errors.add(where + ": unresolved $ref " + rs); return null; }
      cur = cm.get(key);
    }
    refStack.push(rs);
    try {
      return deref(cur, where);
    } finally {
      refStack.pop();
    }
  }

  @SuppressWarnings("unchecked")
  private Object schema(Object node, String where) {
    if (node == null) { errors.add(where + ": missing schema"); return null; }
    if (node instanceof Map<?, ?> raw && raw.containsKey("$ref")) {
      String rs = String.valueOf(raw.get("$ref"));
      if (refStack.contains(rs)) { errors.add(where + ": cyclic $ref " + rs); return null; }
      Object target = deref(node, where);
      if (target == null) return null;
      refStack.push(rs);
      try {
        return schemaBody((Map<String, Object>) target, where);
      } finally {
        refStack.pop();
      }
    }
    if (!(node instanceof Map)) { errors.add(where + ": schema must be an object"); return null; }
    return schemaBody((Map<String, Object>) node, where);
  }

  @SuppressWarnings("unchecked")
  private Object schemaBody(Map<String, Object> m, String where) {
    Map<String, Object> out = new LinkedHashMap<>();
    Object type = m.get("type");
    boolean nullable = Boolean.TRUE.equals(m.get("nullable"));
    if (type instanceof List<?> tl) {
      List<Object> rest = new ArrayList<>(tl);
      if (rest.remove("null")) nullable = true;
      if (rest.size() != 1) { errors.add(where + ": exactly one non-null type is supported"); return null; }
      type = rest.get(0);
    }
    if (!(type instanceof String t) || !Set.of("object", "array", "string", "integer", "number", "boolean").contains(t)) {
      errors.add(where + ": schema needs a supported type");
      return null;
    }
    out.put("type", t);
    if (nullable) out.put("nullable", true);
    for (Map.Entry<String, Object> e : m.entrySet()) {
      String k = e.getKey();
      Object v = e.getValue();
      if (k.equals("type") || k.equals("nullable") || ANNOTATIONS.contains(k) || k.startsWith("x-")) continue;
      if (REFUSED.contains(k)) { errors.add(where + ": " + k + " is not supported (the contract must be positive and unambiguous)"); continue; }
      switch (k) {
        case "maxLength": out.put("max_length", v); break;
        case "minLength": out.put("min_length", v); break;
        case "minimum": out.put("minimum", v); break;
        case "maximum": out.put("maximum", v); break;
        case "maxItems": out.put("max_items", v); break;
        case "minItems": out.put("min_items", v); break;
        case "maxProperties": out.put("max_fields", v); break;
        case "enum": out.put("enum", v); break;
        case "required": out.put("required", v); break;
        case "pattern": out.put("pattern", anchor(String.valueOf(v))); break;
        case "format":
          if (Formats.KNOWN.contains(v)) out.put("format", v);
          else if (v.equals("int32") && t.equals("integer")) { out.putIfAbsent("minimum", (long) Integer.MIN_VALUE); out.putIfAbsent("maximum", (long) Integer.MAX_VALUE); }
          // outros formatos (email, uri, int64...) são anotação: o contrato fica menos estrito, nunca mais largo
          break;
        case "items": {
          Object s = schema(v, where + "/items");
          if (s != null) out.put("items", s);
          break;
        }
        case "properties": {
          Map<String, Object> props = new LinkedHashMap<>();
          for (Map.Entry<String, Object> pe : ((Map<String, Object>) v).entrySet()) {
            Object s = schema(pe.getValue(), where + "/" + pe.getKey());
            if (s != null) props.put(pe.getKey(), s);
          }
          out.put("properties", props);
          break;
        }
        case "additionalProperties":
          if (Boolean.TRUE.equals(v)) out.put("additional_fields", "allow");
          else if (!Boolean.FALSE.equals(v)) errors.add(where + ": additionalProperties with a schema is not supported");
          break;
        default:
          errors.add(where + ": unsupported keyword " + k);
      }
    }
    return out;
  }

  /** Padrão do OpenAPI busca em qualquer lugar; o do guard casa o texto inteiro. */
  static String anchor(String p) {
    boolean start = p.startsWith("^"), end = p.endsWith("$") && !p.endsWith("\\$");
    String core = p.substring(start ? 1 : 0, end ? p.length() - 1 : p.length());
    return (start ? "" : ".*") + "(?:" + core + ")" + (end ? "" : ".*");
  }
}
