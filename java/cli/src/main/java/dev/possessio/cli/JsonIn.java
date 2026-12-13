// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Leitor JSON estrito (RFC 8259); números inteiros viram {@code Long}, chave duplicada é erro. */
public final class JsonIn {
  private final String s;
  private int i;

  public JsonIn(String s) { this.s = s; }

  /** JSON inválido. */
  public static final class JsonException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    JsonException(String m) { super(m); }
  }

  public Object parse() {
    Object v = value();
    ws();
    if (i != s.length()) throw err("trailing content");
    return v;
  }

  private JsonException err(String m) { return new JsonException("JSON at " + i + ": " + m); }

  private void ws() {
    while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++;
  }

  private Object value() {
    ws();
    if (i >= s.length()) throw err("unexpected end");
    char c = s.charAt(i);
    switch (c) {
      case '{': return object();
      case '[': return array();
      case '"': return string();
      case 't': return lit("true", Boolean.TRUE);
      case 'f': return lit("false", Boolean.FALSE);
      case 'n': return lit("null", null);
      default: return number();
    }
  }

  private Object lit(String w, Object v) {
    if (!s.startsWith(w, i)) throw err("bad literal");
    i += w.length();
    return v;
  }

  private Map<String, Object> object() {
    Map<String, Object> m = new LinkedHashMap<>();
    i++;
    ws();
    if (i < s.length() && s.charAt(i) == '}') {
      i++;
      return m;
    }
    while (true) {
      ws();
      if (i >= s.length() || s.charAt(i) != '"') throw err("expected key");
      String k = string();
      ws();
      if (i >= s.length() || s.charAt(i++) != ':') throw err("expected :");
      if (m.containsKey(k)) throw err("duplicate key " + k);
      m.put(k, value());
      ws();
      if (i >= s.length()) throw err("unexpected end");
      char c = s.charAt(i++);
      if (c == '}') return m;
      if (c != ',') throw err("expected , or }");
    }
  }

  private List<Object> array() {
    List<Object> l = new ArrayList<>();
    i++;
    ws();
    if (i < s.length() && s.charAt(i) == ']') {
      i++;
      return l;
    }
    while (true) {
      l.add(value());
      ws();
      if (i >= s.length()) throw err("unexpected end");
      char c = s.charAt(i++);
      if (c == ']') return l;
      if (c != ',') throw err("expected , or ]");
    }
  }

  private String string() {
    StringBuilder sb = new StringBuilder();
    i++;
    while (true) {
      if (i >= s.length()) throw err("unterminated string");
      char c = s.charAt(i++);
      if (c == '"') return sb.toString();
      if (c < 0x20) throw err("control character in string");
      if (c != '\\') {
        sb.append(c);
        continue;
      }
      if (i >= s.length()) throw err("bad escape");
      char e = s.charAt(i++);
      switch (e) {
        case '"': sb.append('"'); break;
        case '\\': sb.append('\\'); break;
        case '/': sb.append('/'); break;
        case 'b': sb.append('\b'); break;
        case 'f': sb.append('\f'); break;
        case 'n': sb.append('\n'); break;
        case 'r': sb.append('\r'); break;
        case 't': sb.append('\t'); break;
        case 'u':
          if (i + 4 > s.length() || !s.substring(i, i + 4).matches("[0-9a-fA-F]{4}")) throw err("bad \\u escape");
          sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
          i += 4;
          break;
        default: throw err("bad escape");
      }
    }
  }

  private Object number() {
    int start = i;
    while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
    String n = s.substring(start, i);
    if (!n.matches("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")) throw err("bad number");
    if (n.matches("-?(0|[1-9][0-9]*)")) {
      try {
        return Long.parseLong(n);
      } catch (NumberFormatException ex) {
        throw err("integer out of range");
      }
    }
    return Double.parseDouble(n);
  }
}
