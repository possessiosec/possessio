// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Parser JSON estrito sobre bytes (RFC 8259) que recusa o que dois parsers leriam diferente (BK-G20):
 * BOM, comentários, dados após o valor, vírgula final, chave duplicada (comparada depois de decodificar
 * os escapes), UTF-8 inválido ou em forma longa, surrogate solto, inteiro fora de ±(2^53 - 1), expoente
 * absurdo e aninhamento acima do limite. Objetos viram {@link LinkedHashMap}, arrays {@link List},
 * inteiros {@link Long}, frações {@link BigDecimal}, {@code null} vira {@code null}.
 */
public final class StrictJson {
  static final long MAX_SAFE = 9007199254740991L;
  private final byte[] b;
  private final int maxDepth;
  private final boolean refuseNul;
  private int i;

  private StrictJson(byte[] b, int maxDepth, boolean refuseNul) {
    this.b = b;
    this.maxDepth = maxDepth;
    this.refuseNul = refuseNul;
  }

  /** Parse de configuração e corpus (aceita {@code \u0000} escapado, profundidade 64). */
  public static Object parse(byte[] bytes) { return new StrictJson(bytes, 64, false).document(); }

  /** Parse de corpo de requisição: NUL recusado, profundidade limitada pela rota. */
  static Object parseBody(byte[] bytes, int maxDepth) { return new StrictJson(bytes, maxDepth, true).document(); }

  private Object document() {
    if (b.length >= 3 && (b[0] & 0xff) == 0xef && (b[1] & 0xff) == 0xbb && (b[2] & 0xff) == 0xbf) fail("bom");
    ws();
    Object v = value(0, "");
    ws();
    if (i != b.length) fail("trailing_data");
    return v;
  }

  private AmbiguousInputException fail(String type) { throw new AmbiguousInputException(type, ""); }

  private int peek() { return i < b.length ? b[i] & 0xff : -1; }

  private void ws() {
    while (i < b.length) {
      int c = b[i] & 0xff;
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') i++;
      else if (c == '/') fail("json_comment");
      else return;
    }
  }

  private Object value(int depth, String path) {
    if (depth > maxDepth) fail("depth");
    ws();
    int c = peek();
    switch (c) {
      case '{': return object(depth, path);
      case '[': return array(depth, path);
      case '"': return string();
      case 't': literal("true"); return Boolean.TRUE;
      case 'f': literal("false"); return Boolean.FALSE;
      case 'n': literal("null"); return null;
      default:
        if (c == '-' || (c >= '0' && c <= '9')) return number();
        throw fail("invalid_json");
    }
  }

  private Map<String, Object> object(int depth, String path) {
    i++;
    Map<String, Object> m = new LinkedHashMap<>();
    ws();
    if (peek() == '}') { i++; return m; }
    while (true) {
      ws();
      if (peek() != '"') fail("invalid_json");
      String k = string();
      if (m.containsKey(k)) fail("duplicate_key");
      ws();
      if (peek() != ':') fail("invalid_json");
      i++;
      m.put(k, value(depth + 1, path));
      ws();
      int c = peek();
      if (c == ',') {
        i++;
        ws();
        if (peek() == '}') fail("trailing_comma");
        continue;
      }
      if (c == '}') { i++; return m; }
      throw fail("invalid_json");
    }
  }

  private List<Object> array(int depth, String path) {
    i++;
    List<Object> l = new ArrayList<>();
    ws();
    if (peek() == ']') { i++; return l; }
    while (true) {
      l.add(value(depth + 1, path));
      ws();
      int c = peek();
      if (c == ',') {
        i++;
        ws();
        if (peek() == ']') fail("trailing_comma");
        continue;
      }
      if (c == ']') { i++; return l; }
      throw fail("invalid_json");
    }
  }

  private void literal(String w) {
    for (int k = 0; k < w.length(); k++) {
      if (peek() != w.charAt(k)) fail("invalid_json");
      i++;
    }
  }

  private String string() {
    i++;
    StringBuilder sb = new StringBuilder();
    int runStart = i;
    while (true) {
      if (i >= b.length) fail("invalid_json");
      int c = b[i] & 0xff;
      if (c == '"' || c == '\\') {
        sb.append(Utf8.decode(b, runStart, i, ""));
        if (c == '"') { i++; return sb.toString(); }
        i++;
        int e = peek();
        i++;
        switch (e) {
          case '"': sb.append('"'); break;
          case '\\': sb.append('\\'); break;
          case '/': sb.append('/'); break;
          case 'b': sb.append('\b'); break;
          case 'f': sb.append('\f'); break;
          case 'n': sb.append('\n'); break;
          case 'r': sb.append('\r'); break;
          case 't': sb.append('\t'); break;
          case 'u': {
            int u = hex4();
            if (Character.isHighSurrogate((char) u)) {
              if (peek() != '\\') fail("lone_surrogate");
              i++;
              if (peek() != 'u') fail("lone_surrogate");
              i++;
              int lo = hex4();
              if (!Character.isLowSurrogate((char) lo)) fail("lone_surrogate");
              sb.append((char) u).append((char) lo);
            } else if (Character.isLowSurrogate((char) u)) {
              fail("lone_surrogate");
            } else {
              if (u == 0 && refuseNul) fail("nul");
              sb.append((char) u);
            }
            break;
          }
          default: fail("invalid_json");
        }
        runStart = i;
      } else if (c < 0x20) {
        fail("invalid_json");
      } else {
        i++;
      }
    }
  }

  private int hex4() {
    if (i + 4 > b.length) fail("invalid_json");
    int v = 0;
    for (int k = 0; k < 4; k++) {
      int d = Character.digit(b[i + k], 16);
      if (d < 0) fail("invalid_json");
      v = v * 16 + d;
    }
    i += 4;
    return v;
  }

  private Object number() {
    int start = i;
    if (peek() == '-') i++;
    if (peek() == '0') {
      i++;
      if (peek() >= '0' && peek() <= '9') fail("leading_zero");
    } else if (peek() >= '1' && peek() <= '9') {
      while (peek() >= '0' && peek() <= '9') i++;
    } else {
      fail("invalid_json");
    }
    boolean integer = true;
    if (peek() == '.') {
      integer = false;
      i++;
      if (!(peek() >= '0' && peek() <= '9')) fail("invalid_json");
      while (peek() >= '0' && peek() <= '9') i++;
    }
    if (peek() == 'e' || peek() == 'E') {
      integer = false;
      i++;
      if (peek() == '+' || peek() == '-') i++;
      int es = i;
      if (!(peek() >= '0' && peek() <= '9')) fail("invalid_json");
      while (peek() >= '0' && peek() <= '9') i++;
      if (i - es > 3) fail("number_out_of_range");
    }
    String t = new String(b, start, i - start, java.nio.charset.StandardCharsets.US_ASCII);
    if (integer) {
      if (t.length() > 17) fail("integer_out_of_range");
      long v = Long.parseLong(t);
      if (v > MAX_SAFE || v < -MAX_SAFE) fail("integer_out_of_range");
      return v;
    }
    BigDecimal d = new BigDecimal(t);
    if (d.precision() > 40) fail("number_out_of_range");
    return d;
  }
}
