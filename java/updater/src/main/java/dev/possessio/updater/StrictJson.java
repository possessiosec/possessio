// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Cópia do parser estrito de possessio-server (o updater não tem dependências), para o pacote de
 * patch virtual (BK-EX54): RFC 8259, recusa membros duplicados,
 * dados após o valor, números com zero à esquerda, surrogates soltos e aninhamento profundo.
 * Inteiros viram {@link Long}; frações e expoentes, {@link Double}.
 */
final class StrictJson {
  private static final int MAX_DEPTH = 16;
  private final String s;
  private int i;

  private StrictJson(String s) { this.s = s; }

  /** @throws IllegalArgumentException se não for exatamente um objeto JSON válido. */
  static Map<String, Object> parseObject(String text) {
    StrictJson p = new StrictJson(text);
    p.ws();
    if (p.peek() != '{') throw new IllegalArgumentException("esperava objeto JSON");
    @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) p.value(0);
    p.ws();
    if (p.i != text.length()) throw new IllegalArgumentException("dados após o JSON");
    return m;
  }

  private static boolean isDigit(char c) { return c >= '0' && c <= '9'; }

  private char peek() { return i < s.length() ? s.charAt(i) : '\0'; }

  private void ws() { while (i < s.length() && " \t\n\r".indexOf(s.charAt(i)) >= 0) i++; }

  private void expect(char c) {
    if (peek() != c) throw new IllegalArgumentException("JSON inválido na posição " + i);
    i++;
  }

  private Object value(int depth) {
    if (depth > MAX_DEPTH) throw new IllegalArgumentException("JSON aninhado demais");
    ws();
    char c = peek();
    switch (c) {
      case '{': return object(depth);
      case '[': return array(depth);
      case '"': return string();
      case 't': literal("true"); return Boolean.TRUE;
      case 'f': literal("false"); return Boolean.FALSE;
      case 'n': literal("null"); return null;
      default:
        if (c == '-' || (c >= '0' && c <= '9')) return number();
        throw new IllegalArgumentException("JSON inválido na posição " + i);
    }
  }

  private Map<String, Object> object(int depth) {
    expect('{');
    Map<String, Object> m = new LinkedHashMap<>();
    ws();
    if (peek() == '}') { i++; return Collections.unmodifiableMap(m); }
    while (true) {
      ws();
      String k = string();
      ws();
      expect(':');
      Object v = value(depth + 1);
      if (m.containsKey(k)) throw new IllegalArgumentException("membro duplicado");
      m.put(k, v);
      ws();
      if (peek() == ',') { i++; continue; }
      expect('}');
      return Collections.unmodifiableMap(m);
    }
  }

  private List<Object> array(int depth) {
    expect('[');
    List<Object> l = new ArrayList<>();
    ws();
    if (peek() == ']') { i++; return Collections.unmodifiableList(l); }
    while (true) {
      l.add(value(depth + 1));
      ws();
      if (peek() == ',') { i++; continue; }
      expect(']');
      return Collections.unmodifiableList(l);
    }
  }

  private String string() {
    expect('"');
    StringBuilder sb = new StringBuilder();
    while (true) {
      if (i >= s.length()) throw new IllegalArgumentException("string não terminada");
      char c = s.charAt(i++);
      if (c == '"') break;
      if (c < 0x20) throw new IllegalArgumentException("caractere de controle em string");
      if (c != '\\') { sb.append(c); continue; }
      if (i >= s.length()) throw new IllegalArgumentException("escape truncado");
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
          if (i + 4 > s.length()) throw new IllegalArgumentException("escape \\u truncado");
          int code = 0;
          for (int k = i; k < i + 4; k++) {
            char h = s.charAt(k);
            int d = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1;
            if (d < 0) throw new IllegalArgumentException("escape \\u precisa de 4 dígitos hexadecimais");
            code = code * 16 + d;
          }
          sb.append((char) code);
          i += 4;
          break;
        default: throw new IllegalArgumentException("escape inválido");
      }
    }
    String out = sb.toString();
    for (int k = 0; k < out.length(); k++) {
      char c = out.charAt(k);
      if (Character.isHighSurrogate(c)) {
        if (k + 1 >= out.length() || !Character.isLowSurrogate(out.charAt(k + 1))) throw new IllegalArgumentException("surrogate solto");
        k++;
      } else if (Character.isLowSurrogate(c)) {
        throw new IllegalArgumentException("surrogate solto");
      }
    }
    return out;
  }

  private Object number() {
    int start = i;
    if (peek() == '-') i++;
    if (peek() == '0') {
      i++;
      if (isDigit(peek())) throw new IllegalArgumentException("zero à esquerda");
    } else if (isDigit(peek())) {
      while (isDigit(peek())) i++;
    } else {
      throw new IllegalArgumentException("número inválido");
    }
    boolean integral = true;
    if (peek() == '.') {
      integral = false;
      i++;
      if (!isDigit(peek())) throw new IllegalArgumentException("número inválido");
      while (isDigit(peek())) i++;
    }
    if (peek() == 'e' || peek() == 'E') {
      integral = false;
      i++;
      if (peek() == '+' || peek() == '-') i++;
      if (!isDigit(peek())) throw new IllegalArgumentException("número inválido");
      while (isDigit(peek())) i++;
    }
    String n = s.substring(start, i);
    if (integral) {
      try { return Long.parseLong(n); } catch (NumberFormatException e) { throw new IllegalArgumentException("inteiro grande demais"); }
    }
    return Double.parseDouble(n);
  }

  private void literal(String word) {
    if (!s.startsWith(word, i)) throw new IllegalArgumentException("JSON inválido na posição " + i);
    i += word.length();
  }
}
