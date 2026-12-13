// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.io.ByteArrayOutputStream;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Leitura do alvo cru e de formulários sem normalizar: recusa o que dois parsers leriam diferente (BK-G20) e
 * devolve os segmentos crus (para casar a rota) e decodificados (para validar parâmetros).
 */
final class Target {
  final List<String> rawSegments;
  final List<String> segments;
  final List<Map.Entry<String, String>> query;

  private Target(List<String> raw, List<String> dec, List<Map.Entry<String, String>> q) {
    rawSegments = raw; segments = dec; query = q;
  }

  static Target parse(String t) {
    if (!t.startsWith("/")) throw new AmbiguousInputException("not_origin_form", "path");
    for (int k = 0; k < t.length(); k++) {
      char c = t.charAt(k);
      if (c < 0x21 || c > 0x7e) throw new AmbiguousInputException("raw_non_ascii", "path");
      if (c == '#') throw new AmbiguousInputException("fragment", "path");
      if (c == '\\') throw new AmbiguousInputException("backslash", "path");
    }
    int q = t.indexOf('?');
    String path = q < 0 ? t : t.substring(0, q);
    List<String> raw = new ArrayList<>(), dec = new ArrayList<>();
    for (String seg : path.substring(1).split("/", -1)) {
      if (seg.equals(".") || seg.equals("..")) throw new AmbiguousInputException("dot_segment", "path");
      if (seg.indexOf(';') >= 0) throw new AmbiguousInputException("semicolon", "path");
      raw.add(seg);
      dec.add(decode(seg, false, true, "path"));
    }
    List<Map.Entry<String, String>> query = q < 0 ? List.of() : pairs(t.substring(q + 1), "query");
    return new Target(raw, dec, query);
  }

  /** {@code a=1&b=2}, com {@code +} como espaço. Também lê corpos {@code x-www-form-urlencoded}. */
  static List<Map.Entry<String, String>> pairs(String s, String where) {
    List<Map.Entry<String, String>> out = new ArrayList<>();
    if (s.isEmpty()) return out;
    if (s.indexOf(';') >= 0) throw new AmbiguousInputException("semicolon", where);
    for (String p : s.split("&", -1)) {
      if (p.isEmpty()) throw new AmbiguousInputException("empty_parameter", where);
      int e = p.indexOf('=');
      String n = e < 0 ? p : p.substring(0, e), v = e < 0 ? "" : p.substring(e + 1);
      if (n.isEmpty()) throw new AmbiguousInputException("empty_parameter", where);
      out.add(new AbstractMap.SimpleImmutableEntry<>(decode(n, true, false, where), decode(v, true, false, where)));
    }
    return out;
  }

  static List<Map.Entry<String, String>> form(byte[] body) {
    for (byte b : body) if (b < 0x21 || b > 0x7e) throw new AmbiguousInputException("raw_non_ascii", "/");
    return pairs(new String(body, java.nio.charset.StandardCharsets.US_ASCII), "/");
  }

  /**
   * Decodifica percent-encoding estrito. No caminho recusa qualquer {@code %25}, barra e ponto codificados; na
   * query recusa {@code %25} seguido de dois hexadecimais (codificação dupla). NUL e controle sempre recusados.
   */
  private static String decode(String s, boolean plusIsSpace, boolean inPath, String where) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
    for (int k = 0; k < s.length(); k++) {
      char c = s.charAt(k);
      if (c == '%') {
        if (k + 2 >= s.length()) throw new AmbiguousInputException("invalid_percent", where);
        int h = Character.digit(s.charAt(k + 1), 16), l = Character.digit(s.charAt(k + 2), 16);
        if (h < 0 || l < 0) throw new AmbiguousInputException("invalid_percent", where);
        int b = h * 16 + l;
        if (b == 0x25) {
          boolean hexFollows = k + 4 < s.length() && Character.digit(s.charAt(k + 3), 16) >= 0 && Character.digit(s.charAt(k + 4), 16) >= 0;
          if (inPath || hexFollows) throw new AmbiguousInputException("double_encoding", where);
        }
        if (inPath && (b == 0x2f || b == 0x5c)) throw new AmbiguousInputException("encoded_slash", where);
        if (inPath && b == 0x2e) throw new AmbiguousInputException("encoded_dot", where);
        if (b == 0) throw new AmbiguousInputException("nul", where);
        if (b < 0x20 || b == 0x7f) throw new AmbiguousInputException("control", where);
        out.write(b);
        k += 2;
      } else if (c == '+' && plusIsSpace) {
        out.write(' ');
      } else {
        out.write(c);
      }
    }
    return Utf8.decode(out.toByteArray(), where);
  }
}
