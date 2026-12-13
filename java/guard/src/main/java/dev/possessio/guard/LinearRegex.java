// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.List;

/**
 * Expressão regular em tempo linear (subconjunto da sintaxe RE2), casamento sempre do texto inteiro
 * (BK-G11). Compila para um NFA de Thompson simulado em paralelo (Pike VM): custo O(texto × estados),
 * sem retrocesso. Recusa na compilação o que não é linear ou não é RE2: retrovisor ({@code \1}),
 * lookaround, grupos nomeados e flags, quantificador preguiçoso ou possessivo, classes Unicode
 * ({@code \p}), fronteiras ({@code \b}), repetição acima de {@value #MAX_REPEAT} e programa acima de
 * {@value #MAX_STATES} estados.
 */
public final class LinearRegex {
  static final int MAX_REPEAT = 1000;
  static final int MAX_STATES = 10_000;

  private static final int CHAR = 0, SPLIT = 1, JMP = 2, MATCH = 3;
  private final int[] op;
  private final int[] x;
  private final int[] y;
  private final CharSet[] sets;
  private final String source;

  private LinearRegex(String source, List<int[]> prog, List<CharSet> setList) {
    this.source = source;
    op = new int[prog.size()];
    x = new int[prog.size()];
    y = new int[prog.size()];
    for (int k = 0; k < prog.size(); k++) { op[k] = prog.get(k)[0]; x[k] = prog.get(k)[1]; y[k] = prog.get(k)[2]; }
    sets = setList.toArray(new CharSet[0]);
  }

  /** @throws CompileException com "pattern" na mensagem, se a expressão não for aceita. */
  public static LinearRegex compile(String pattern) {
    Node n = new Parser(pattern).parseAll();
    Builder b = new Builder();
    b.emit(n);
    b.add(MATCH, 0, 0, null);
    if (b.prog.size() > MAX_STATES) throw new CompileException("pattern cost: " + b.prog.size() + " states > " + MAX_STATES);
    return new LinearRegex(pattern, b.prog, b.sets);
  }

  /** Número de estados do programa; o compilador multiplica pelo tamanho máximo do campo (custo). */
  public int states() { return op.length; }

  public String source() { return source; }

  /** {@code true} se o texto inteiro casa. */
  public boolean matches(CharSequence s) {
    int n = op.length;
    int[] cur = new int[n], next = new int[n];
    int[] mark = new int[n];
    int gen = 1;
    int cc = add(cur, 0, 0, mark, gen);
    int pos = 0;
    while (pos < s.length()) {
      int cp = Character.codePointAt(s, pos);
      pos += Character.charCount(cp);
      gen++;
      int nc = 0;
      for (int k = 0; k < cc; k++) {
        int pc = cur[k];
        if (op[pc] == CHAR && sets[pc].contains(cp)) nc = add(next, nc, pc + 1, mark, gen);
      }
      int[] t = cur; cur = next; next = t;
      cc = nc;
      if (cc == 0) return false;
    }
    for (int k = 0; k < cc; k++) if (op[cur[k]] == MATCH) return true;
    return false;
  }

  private int add(int[] list, int count, int pc, int[] mark, int gen) {
    // fecho-ε iterativo com pilha explícita
    int[] stack = new int[op.length * 2 + 2];
    int sp = 0;
    stack[sp++] = pc;
    while (sp > 0) {
      int p = stack[--sp];
      if (mark[p] == gen) continue;
      mark[p] = gen;
      switch (op[p]) {
        case JMP: stack[sp++] = x[p]; break;
        case SPLIT: stack[sp++] = y[p]; stack[sp++] = x[p]; break;
        default: list[count++] = p;
      }
    }
    return count;
  }

  // ---- AST ----
  private interface Node {}
  private record Lit(CharSet set) implements Node {}
  private record Cat(List<Node> items) implements Node {}
  private record Alt(List<Node> items) implements Node {}
  private record Rep(Node body, int min, int max) implements Node {}

  /** Conjunto de pontos de código como intervalos, com negação. */
  static final class CharSet {
    final List<int[]> ranges = new ArrayList<>();
    boolean negated;

    CharSet add(int lo, int hi) { ranges.add(new int[] {lo, hi}); return this; }

    boolean contains(int cp) {
      boolean in = false;
      for (int[] r : ranges) if (cp >= r[0] && cp <= r[1]) { in = true; break; }
      return in != negated;
    }

    static CharSet of(int c) { return new CharSet().add(c, c); }

    static CharSet dot() { CharSet s = new CharSet().add('\n', '\n'); s.negated = true; return s; }
  }

  private static final class Builder {
    final List<int[]> prog = new ArrayList<>();
    final List<CharSet> sets = new ArrayList<>();

    int add(int o, int a, int c, CharSet s) {
      if (prog.size() > MAX_STATES) throw new CompileException("pattern cost: more than " + MAX_STATES + " states");
      prog.add(new int[] {o, a, c});
      sets.add(s);
      return prog.size() - 1;
    }

    void emit(Node n) {
      if (n instanceof Lit l) {
        add(CHAR, 0, 0, l.set());
      } else if (n instanceof Cat c) {
        for (Node m : c.items()) emit(m);
      } else if (n instanceof Alt a) {
        List<Integer> jumps = new ArrayList<>();
        for (int k = 0; k < a.items().size(); k++) {
          if (k < a.items().size() - 1) {
            int split = add(SPLIT, 0, 0, null);
            prog.get(split)[1] = prog.size();
            emit(a.items().get(k));
            jumps.add(add(JMP, 0, 0, null));
            prog.get(split)[2] = prog.size();
          } else {
            emit(a.items().get(k));
          }
        }
        for (int j : jumps) prog.get(j)[1] = prog.size();
      } else if (n instanceof Rep r) {
        for (int k = 0; k < r.min(); k++) emit(r.body());
        if (r.max() < 0) {
          int split = add(SPLIT, 0, 0, null);
          prog.get(split)[1] = prog.size();
          emit(r.body());
          add(JMP, split, 0, null);
          prog.get(split)[2] = prog.size();
        } else {
          List<Integer> splits = new ArrayList<>();
          for (int k = r.min(); k < r.max(); k++) {
            int split = add(SPLIT, 0, 0, null);
            prog.get(split)[1] = prog.size();
            splits.add(split);
            emit(r.body());
          }
          for (int s : splits) prog.get(s)[2] = prog.size();
        }
      }
    }
  }

  private static final class Parser {
    final String s;
    int i;

    Parser(String s) { this.s = s; }

    CompileException err(String why) { return new CompileException("pattern refused (" + why + ") at " + i); }

    Node parseAll() {
      if (s.startsWith("^")) i = 1;
      Node n = alt(0);
      if (i == s.length() - 1 && s.charAt(i) == '$') i++;
      if (i != s.length()) throw err(s.charAt(i) == ')' ? "unbalanced )" : "anchor or character not supported here");
      return n;
    }

    Node alt(int depth) {
      if (depth > 32) throw err("nesting");
      List<Node> items = new ArrayList<>();
      items.add(cat(depth));
      while (i < s.length() && s.charAt(i) == '|') { i++; items.add(cat(depth)); }
      return items.size() == 1 ? items.get(0) : new Alt(items);
    }

    Node cat(int depth) {
      List<Node> items = new ArrayList<>();
      while (i < s.length()) {
        char c = s.charAt(i);
        if (c == '|' || c == ')') break;
        if (c == '$' && i == s.length() - 1) break;
        items.add(quant(atom(depth)));
      }
      return new Cat(items);
    }

    Node quant(Node a) {
      if (i >= s.length()) return a;
      char c = s.charAt(i);
      int min, max;
      if (c == '*') { min = 0; max = -1; i++; }
      else if (c == '+') { min = 1; max = -1; i++; }
      else if (c == '?') { min = 0; max = 1; i++; }
      else if (c == '{') {
        int close = s.indexOf('}', i);
        if (close < 0) throw err("unescaped {");
        String body = s.substring(i + 1, close);
        if (!body.matches("[0-9]{1,5}(,[0-9]{0,5})?")) throw err("bad repeat");
        String[] parts = body.split(",", -1);
        min = Integer.parseInt(parts[0]);
        max = parts.length == 1 ? min : parts[1].isEmpty() ? -1 : Integer.parseInt(parts[1]);
        if (min > MAX_REPEAT || max > MAX_REPEAT) throw err("repeat above " + MAX_REPEAT);
        if (max >= 0 && max < min) throw err("repeat max < min");
        i = close + 1;
      } else {
        return a;
      }
      if (i < s.length() && (s.charAt(i) == '?' || s.charAt(i) == '+')) throw err("lazy or possessive quantifier");
      if (i < s.length() && "*+?{".indexOf(s.charAt(i)) >= 0) throw err("stacked quantifier");
      return new Rep(a, min, max);
    }

    Node atom(int depth) {
      char c = s.charAt(i);
      switch (c) {
        case '(': {
          i++;
          if (s.startsWith("?:", i)) i += 2;
          else if (i < s.length() && s.charAt(i) == '?') throw err("lookaround, named group or flags");
          Node n = alt(depth + 1);
          if (i >= s.length() || s.charAt(i) != ')') throw err("unbalanced (");
          i++;
          return n;
        }
        case '[': return new Lit(cls());
        case '.': i++; return new Lit(CharSet.dot());
        case '\\': return new Lit(escape(false));
        case '^': case '$': throw err("anchor in the middle");
        case '*': case '+': case '?': case '{': throw err("quantifier without operand");
        case '}': case ']': throw err("unescaped " + c);
        default: {
          int cp = s.codePointAt(i);
          i += Character.charCount(cp);
          return new Lit(CharSet.of(cp));
        }
      }
    }

    CharSet escape(boolean inClass) {
      i++;
      if (i >= s.length()) throw err("trailing backslash");
      char e = s.charAt(i++);
      switch (e) {
        case 'd': return new CharSet().add('0', '9');
        case 'D': { CharSet x = new CharSet().add('0', '9'); x.negated = true; return x; }
        case 'w': return word();
        case 'W': { CharSet x = word(); x.negated = true; return x; }
        case 's': return space();
        case 'S': { CharSet x = space(); x.negated = true; return x; }
        case 'n': return CharSet.of('\n');
        case 't': return CharSet.of('\t');
        case 'r': return CharSet.of('\r');
        default:
          if (e >= '0' && e <= '9') throw err("backreference");
          if ("\\.-[](){}*+?|^$/".indexOf(e) >= 0) return CharSet.of(e);
          throw err("unsupported escape \\" + e);
      }
    }

    static CharSet word() { return new CharSet().add('a', 'z').add('A', 'Z').add('0', '9').add('_', '_'); }

    static CharSet space() { return new CharSet().add(' ', ' ').add('\t', '\r'); }

    CharSet cls() {
      i++;
      CharSet out = new CharSet();
      if (i < s.length() && s.charAt(i) == '^') { out.negated = true; i++; }
      boolean first = true;
      while (true) {
        if (i >= s.length()) throw err("unterminated class");
        char c = s.charAt(i);
        if (c == ']' && !first) { i++; return out; }
        if (s.startsWith("[:", i)) throw err("POSIX class");
        int lo;
        if (c == '\\') {
          CharSet e = escape(true);
          if (e.negated || e.ranges.size() != 1 || e.ranges.get(0)[0] != e.ranges.get(0)[1]) {
            if (e.negated) throw err("negated escape inside class");
            out.ranges.addAll(e.ranges);
            first = false;
            continue;
          }
          lo = e.ranges.get(0)[0];
        } else {
          lo = s.codePointAt(i);
          i += Character.charCount(lo);
        }
        int hi = lo;
        if (i + 1 < s.length() && s.charAt(i) == '-' && s.charAt(i + 1) != ']') {
          i++;
          if (s.charAt(i) == '\\') {
            CharSet e = escape(true);
            if (e.ranges.size() != 1 || e.ranges.get(0)[0] != e.ranges.get(0)[1]) throw err("bad range");
            hi = e.ranges.get(0)[0];
          } else {
            hi = s.codePointAt(i);
            i += Character.charCount(hi);
          }
          if (hi < lo) throw err("bad range");
        }
        out.add(lo, hi);
        first = false;
      }
    }
  }
}
