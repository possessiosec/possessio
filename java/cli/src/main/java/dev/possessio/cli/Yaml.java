// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Subconjunto de YAML em bloco, suficiente para {@code possessio.yaml}, {@code possessio.lock} e
 * configurações do Envoy: mapas, listas, escalares simples ou entre aspas, blocos literais
 * ({@code |}) e as formas de fluxo {@code []}, {@code {}} e {@code [a, b]}.
 *
 * <p>Falha fechada: âncoras, aliases, tags, merge keys, chaves duplicadas e tabulação na
 * indentação são recusados, porque mudariam o significado do que o {@code doctor} verifica.
 */
public final class Yaml {
  private Yaml() {}

  /** Erro de leitura com o número da linha. */
  public static final class YamlException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    YamlException(int line, String message) { super("line " + line + ": " + message); }
  }

  private static final Pattern INT = Pattern.compile("-?(0|[1-9][0-9]*)");

  private record Line(int number, int indent, String text) {}

  /** Lê um documento cuja raiz é um mapa (documento vazio vira mapa vazio). */
  @SuppressWarnings("unchecked")
  public static Map<String, Object> parseMap(String text) {
    Object o = parse(text);
    if (o == null) return new LinkedHashMap<>();
    if (!(o instanceof Map)) throw new YamlException(1, "root is not a map");
    return (Map<String, Object>) o;
  }

  /** Lê um documento. */
  public static Object parse(String text) {
    List<Line> lines = new ArrayList<>();
    String[] raw = text.replace("\r\n", "\n").split("\n", -1);
    for (int i = 0; i < raw.length; i++) {
      String s = raw[i];
      int indent = 0;
      while (indent < s.length() && (s.charAt(indent) == ' ' || s.charAt(indent) == '\t')) {
        if (s.charAt(indent) == '\t') throw new YamlException(i + 1, "tab in indentation");
        indent++;
      }
      lines.add(new Line(i + 1, indent, s));
    }
    Parser p = new Parser(lines);
    p.skipBlank();
    if (p.pos >= lines.size()) return null;
    if (lines.get(p.pos).text.strip().equals("---")) {
      p.pos++;
      p.skipBlank();
    }
    Object value = p.block(lines.get(p.pos).indent);
    p.skipBlank();
    if (p.pos < lines.size()) throw new YamlException(lines.get(p.pos).number, "unexpected content");
    return value;
  }

  private static final class Parser {
    final List<Line> lines;
    int pos;

    Parser(List<Line> lines) { this.lines = lines; }

    void skipBlank() {
      while (pos < lines.size() && stripComment(lines.get(pos).text, lines.get(pos).number).isBlank()) pos++;
    }

    Object block(int indent) {
      Line l = lines.get(pos);
      String content = stripComment(l.text, l.number).strip();
      if (content.equals("-") || content.startsWith("- ")) return list(indent);
      return map(indent, null);
    }

    List<Object> list(int indent) {
      List<Object> out = new ArrayList<>();
      while (true) {
        skipBlank();
        if (pos >= lines.size()) break;
        Line l = lines.get(pos);
        if (l.indent < indent) break;
        if (l.indent > indent) throw new YamlException(l.number, "bad indentation");
        String content = stripComment(l.text, l.number).strip();
        if (!(content.equals("-") || content.startsWith("- "))) break;
        String rest = content.substring(1).strip();
        if (rest.isEmpty()) {
          pos++;
          skipBlank();
          if (pos < lines.size() && lines.get(pos).indent > indent) out.add(block(lines.get(pos).indent));
          else out.add(null);
        } else if (looksLikeKey(rest)) {
          // "- key: value" abre um mapa cuja indentação é a da chave.
          String afterDash = l.text.substring(l.indent + 1);
          int childIndent = l.indent + 1 + (afterDash.length() - afterDash.stripLeading().length());
          out.add(map(childIndent, rest));
        } else {
          pos++;
          out.add(scalarOrInline(rest, l.number));
        }
      }
      return out;
    }

    Map<String, Object> map(int indent, String firstInline) {
      Map<String, Object> out = new LinkedHashMap<>();
      boolean first = firstInline != null;
      while (true) {
        String content;
        int number;
        if (first) {
          content = firstInline;
          number = lines.get(pos).number;
          first = false;
        } else {
          skipBlank();
          if (pos >= lines.size()) break;
          Line l = lines.get(pos);
          if (l.indent < indent) break;
          if (l.indent > indent) throw new YamlException(l.number, "bad indentation");
          content = stripComment(l.text, l.number).strip();
          number = l.number;
          if (content.equals("-") || content.startsWith("- ")) break;
        }
        int colon = keyEnd(content, number);
        String key = unquoteKey(content.substring(0, colon).strip(), number);
        if (key.equals("<<")) throw new YamlException(number, "merge keys are not supported");
        if (out.containsKey(key)) throw new YamlException(number, "duplicate key " + key);
        String rest = content.substring(colon + 1).strip();
        pos++;
        if (rest.isEmpty()) {
          skipBlank();
          if (pos < lines.size() && lines.get(pos).indent > indent) {
            out.put(key, block(lines.get(pos).indent));
          } else if (pos < lines.size() && lines.get(pos).indent == indent && isListItem(lines.get(pos))) {
            out.put(key, list(indent));
          } else {
            out.put(key, null);
          }
        } else if (rest.equals("|") || rest.equals("|-")) {
          out.put(key, literal(indent, rest.equals("|-")));
        } else {
          out.put(key, scalarOrInline(rest, number));
        }
      }
      return out;
    }

    boolean isListItem(Line l) {
      String c = stripComment(l.text, l.number).strip();
      return c.equals("-") || c.startsWith("- ");
    }

    String literal(int parentIndent, boolean strip) {
      StringBuilder sb = new StringBuilder();
      int blockIndent = -1;
      while (pos < lines.size()) {
        Line l = lines.get(pos);
        if (l.text.isBlank()) {
          sb.append('\n');
          pos++;
          continue;
        }
        if (l.indent <= parentIndent) break;
        if (blockIndent < 0) blockIndent = l.indent;
        if (l.indent < blockIndent) break;
        sb.append(l.text.substring(blockIndent)).append('\n');
        pos++;
      }
      String s = sb.toString();
      while (s.endsWith("\n\n")) s = s.substring(0, s.length() - 1);
      if (strip) s = s.replaceAll("\n+$", "");
      return s;
    }
  }

  private static boolean looksLikeKey(String s) {
    try {
      keyEnd(s, 0);
      return true;
    } catch (YamlException e) {
      return false;
    }
  }

  /** Posição do ':' que separa chave e valor, respeitando aspas. */
  private static int keyEnd(String s, int number) {
    int i = 0;
    if (!s.isEmpty() && (s.charAt(0) == '"' || s.charAt(0) == '\'')) {
      i = closingQuote(s, 0, number) + 1;
    }
    if (!s.isEmpty() && (s.charAt(0) == '[' || s.charAt(0) == '{')) throw new YamlException(number, "not a key");
    for (; i < s.length(); i++) {
      if (s.charAt(i) == ':' && (i + 1 == s.length() || s.charAt(i + 1) == ' ')) return i;
    }
    throw new YamlException(number, "expected key: value");
  }

  private static String unquoteKey(String k, int number) {
    if (k.isEmpty()) throw new YamlException(number, "empty key");
    Object v = scalar(k, number);
    return String.valueOf(v);
  }

  private static int closingQuote(String s, int start, int number) {
    char q = s.charAt(start);
    for (int i = start + 1; i < s.length(); i++) {
      char c = s.charAt(i);
      if (q == '"' && c == '\\') {
        i++;
        continue;
      }
      if (c == q) {
        if (q == '\'' && i + 1 < s.length() && s.charAt(i + 1) == '\'') {
          i++;
          continue;
        }
        return i;
      }
    }
    throw new YamlException(number, "unterminated quote");
  }

  /** Remove comentário ({@code #} precedido de espaço, fora de aspas). */
  static String stripComment(String s, int number) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if ((c == '"' || c == '\'') && (i == 0 || " :[{,-".indexOf(s.charAt(i - 1)) >= 0)) {
        i = closingQuote(s, i, number);
      } else if (c == '#' && (i == 0 || s.charAt(i - 1) == ' ')) {
        return s.substring(0, i);
      }
    }
    return s;
  }

  private static Object scalarOrInline(String s, int number) {
    if (s.startsWith("[")) {
      if (!s.endsWith("]")) throw new YamlException(number, "unterminated flow sequence");
      String inner = s.substring(1, s.length() - 1).strip();
      List<Object> out = new ArrayList<>();
      if (inner.isEmpty()) return out;
      for (String part : splitFlow(inner, number)) out.add(scalar(part.strip(), number));
      return out;
    }
    if (s.startsWith("{")) {
      if (!s.equals("{}") && !s.replace(" ", "").equals("{}")) {
        throw new YamlException(number, "only empty flow maps are supported");
      }
      return new LinkedHashMap<String, Object>();
    }
    return scalar(s, number);
  }

  private static List<String> splitFlow(String s, int number) {
    List<String> parts = new ArrayList<>();
    int start = 0;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '"' || c == '\'') i = closingQuote(s, i, number);
      else if (c == '[' || c == '{') throw new YamlException(number, "nested flow collections are not supported");
      else if (c == ',') {
        parts.add(s.substring(start, i));
        start = i + 1;
      }
    }
    parts.add(s.substring(start));
    return parts;
  }

  private static Object scalar(String s, int number) {
    if (s.isEmpty()) return null;
    char c0 = s.charAt(0);
    if (c0 == '&' || c0 == '*' || c0 == '!') throw new YamlException(number, "anchors, aliases and tags are not supported");
    if (c0 == '|' || c0 == '>') throw new YamlException(number, "block scalar not allowed here");
    if (c0 == '"') {
      int end = closingQuote(s, 0, number);
      if (end != s.length() - 1) throw new YamlException(number, "text after quoted scalar");
      return unescapeDouble(s.substring(1, end), number);
    }
    if (c0 == '\'') {
      int end = closingQuote(s, 0, number);
      if (end != s.length() - 1) throw new YamlException(number, "text after quoted scalar");
      return s.substring(1, end).replace("''", "'");
    }
    switch (s) {
      case "true": case "True": case "TRUE": return Boolean.TRUE;
      case "false": case "False": case "FALSE": return Boolean.FALSE;
      case "null": case "Null": case "NULL": case "~": return null;
      default: break;
    }
    if (INT.matcher(s).matches()) {
      try {
        return Long.parseLong(s);
      } catch (NumberFormatException e) {
        return s;
      }
    }
    return s;
  }

  private static String unescapeDouble(String s, int number) {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c != '\\') {
        sb.append(c);
        continue;
      }
      if (++i >= s.length()) throw new YamlException(number, "bad escape");
      char e = s.charAt(i);
      switch (e) {
        case 'n': sb.append('\n'); break;
        case 't': sb.append('\t'); break;
        case 'r': sb.append('\r'); break;
        case '"': sb.append('"'); break;
        case '\\': sb.append('\\'); break;
        case '/': sb.append('/'); break;
        case '0': sb.append('\0'); break;
        case 'u':
          if (i + 4 >= s.length()) throw new YamlException(number, "bad escape");
          try {
            sb.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
          } catch (RuntimeException ex) {
            throw new YamlException(number, "bad escape");
          }
          i += 4;
          break;
        default: throw new YamlException(number, "bad escape");
      }
    }
    return sb.toString();
  }

  // ---------------------------------------------------------------- emissão

  /** Escreve em YAML de bloco, com aspas onde um valor simples mudaria de tipo ou de sentido. */
  public static String emit(Object value) {
    StringBuilder sb = new StringBuilder();
    if (value instanceof Map<?, ?> m && !m.isEmpty()) emitMap(sb, m, 0);
    else if (value instanceof List<?> l && !l.isEmpty()) emitList(sb, l, 0);
    else sb.append(inline(value)).append('\n');
    return sb.toString();
  }

  private static void emitMap(StringBuilder sb, Map<?, ?> m, int indent) {
    for (Map.Entry<?, ?> e : m.entrySet()) {
      sb.append(" ".repeat(indent)).append(quoteIfNeeded(String.valueOf(e.getKey()))).append(':');
      emitValue(sb, e.getValue(), indent);
    }
  }

  private static void emitList(StringBuilder sb, List<?> l, int indent) {
    for (Object o : l) {
      sb.append(" ".repeat(indent)).append('-');
      if (o instanceof Map<?, ?> m && !m.isEmpty()) {
        // Primeira chave na mesma linha do traço.
        StringBuilder inner = new StringBuilder();
        emitMap(inner, m, indent + 2);
        sb.append(' ').append(inner.substring(indent + 2));
      } else if (o instanceof List<?> sub && !sub.isEmpty()) {
        sb.append('\n');
        emitList(sb, sub, indent + 2);
      } else {
        sb.append(' ').append(inline(o)).append('\n');
      }
    }
  }

  private static void emitValue(StringBuilder sb, Object v, int indent) {
    if (v instanceof Map<?, ?> m && !m.isEmpty()) {
      sb.append('\n');
      emitMap(sb, m, indent + 2);
    } else if (v instanceof List<?> l && !l.isEmpty()) {
      sb.append('\n');
      emitList(sb, l, indent + 2);
    } else if (v instanceof String s && s.contains("\n") && s.endsWith("\n") && !s.endsWith("\n\n") && literalSafe(s)) {
      sb.append(" |\n");
      for (String line : s.substring(0, s.length() - 1).split("\n", -1)) {
        sb.append(line.isEmpty() ? "" : " ".repeat(indent + 2) + line).append('\n');
      }
    } else {
      sb.append(' ').append(inline(v)).append('\n');
    }
  }

  private static boolean literalSafe(String s) {
    for (String line : s.split("\n")) {
      if (!line.isEmpty() && (line.charAt(0) == ' ' || line.charAt(0) == '\t')) return false;
    }
    return !s.startsWith("\n");
  }

  private static String inline(Object v) {
    if (v == null) return "null";
    if (v instanceof Boolean || v instanceof Long || v instanceof Integer) return v.toString();
    if (v instanceof Map<?, ?>) return "{}";
    if (v instanceof List<?>) return "[]";
    return quoteIfNeeded(v.toString());
  }

  private static final Pattern PLAIN = Pattern.compile("[A-Za-z0-9_./+=-][A-Za-z0-9_./@+=:, -]*");

  static String quoteIfNeeded(String s) {
    boolean plain = PLAIN.matcher(s).matches()
        && !s.endsWith(" ") && !s.endsWith(":") && !s.contains(": ") && !s.contains(" #")
        && !s.startsWith("- ") && !s.equals("-")
        // YAML 1.1 lê "8443:8443" como base 60; aspas valem para os dois dialetos.
        && !s.matches("[0-9][0-9:._-]*")
        && scalar(s, 0) instanceof String;
    if (plain) return s;
    StringBuilder sb = new StringBuilder("\"");
    for (char c : s.toCharArray()) {
      switch (c) {
        case '"': sb.append("\\\""); break;
        case '\\': sb.append("\\\\"); break;
        case '\n': sb.append("\\n"); break;
        case '\t': sb.append("\\t"); break;
        case '\r': sb.append("\\r"); break;
        default:
          if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
          else sb.append(c);
      }
    }
    return sb.append('"').toString();
  }
}
