// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static dev.possessio.updater.VirtualPatch.CHAIN;
import static dev.possessio.updater.VirtualPatch.DISRUPTIVE;
import static dev.possessio.updater.VirtualPatch.DUPLICATE_ID;
import static dev.possessio.updater.VirtualPatch.FIELDS;
import static dev.possessio.updater.VirtualPatch.FORBIDDEN_ACTION;
import static dev.possessio.updater.VirtualPatch.FORBIDDEN_DIRECTIVE;
import static dev.possessio.updater.VirtualPatch.FORBIDDEN_OPERATOR;
import static dev.possessio.updater.VirtualPatch.ID_RANGE;
import static dev.possessio.updater.VirtualPatch.PHASE;
import static dev.possessio.updater.VirtualPatch.RULE_SYNTAX;
import static dev.possessio.updater.VirtualPatch.RULE_TOO_LARGE;
import static dev.possessio.updater.VirtualPatch.STATUS;
import static dev.possessio.updater.VirtualPatch.TOO_MANY_RULES;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Allowlist das regras de patch virtual: só apertam (BK-EX55, BK-EX56, BK-EX57). Porte linha a linha
 * de go/waf/vpatch/rules.go: um subconjunto pequeno da SecLang, que recusa tudo o que não entende;
 * os motivos saem na mesma ordem nos dois lados.
 */
final class VirtualPatchRules {
  private VirtualPatchRules() {}

  static final int MAX_RULES = 50;
  static final int MAX_RULE_BYTES = 4096;
  static final int RULE_ID_MIN = 9_500_000;
  static final int RULE_ID_MAX = 9_599_999;

  private static final Pattern VARIABLE = Pattern.compile("[!&]?[A-Z][A-Z0-9_]*(:[A-Za-z0-9_.-]+)?");
  private static final Pattern BARE = Pattern.compile("[A-Za-z0-9_./-]+");
  private static final Pattern ACTION_NAME = Pattern.compile("[A-Za-z]+");
  private static final Pattern DIGITS = Pattern.compile("[0-9]{1,9}");
  private static final Pattern TRANSFORM = Pattern.compile("[A-Za-z0-9]+");
  private static final Pattern SEVERITY =
      Pattern.compile("[0-7]|EMERGENCY|ALERT|CRITICAL|ERROR|WARNING|NOTICE|INFO|DEBUG");

  /** Nenhum operador lê arquivo (@pmFromFile, @ipMatchFromFile, @inspectFile) nem rede (@rbl, @geoLookup). */
  private static final Set<String> OPERATORS = Set.of("rx", "pm", "streq", "strmatch", "contains",
      "containsWord", "beginsWith", "endsWith", "within", "eq", "ge", "gt", "le", "lt", "detectSQLi",
      "detectXSS", "validateByteRange", "validateUrlEncoding", "validateUtf8Encoding", "ipMatch");

  private static final Set<String> ACTIONS = Set.of("id", "phase", "t", "log", "msg", "tag", "severity",
      "chain", "capture", "logdata", "status", "deny", "block");
  private static final Set<String> NO_VALUE = Set.of("log", "chain", "capture", "deny", "block");
  private static final Set<String> FORBIDDEN_CHILD =
      Set.of("id", "phase", "deny", "block", "msg", "tag", "severity", "status");
  private static final Set<String> ONCE = Set.of("id", "phase", "chain", "status", "severity");

  private record Rule(int id, boolean chain) {}

  /** Aplica a allowlist em ordem e devolve o id de cada regra que inicia uma cadeia. */
  static List<Integer> check(List<String> rules) throws VirtualPatch.Refused {
    if (rules.isEmpty()) throw new VirtualPatch.Refused(FIELDS, "rules vazio");
    if (rules.size() > MAX_RULES)
      throw new VirtualPatch.Refused(TOO_MANY_RULES, rules.size() + " regras, máximo " + MAX_RULES);
    List<Integer> ids = new ArrayList<>();
    Set<Integer> seen = new HashSet<>();
    boolean inChain = false;
    for (int i = 0; i < rules.size(); i++) {
      Rule r;
      try {
        r = rule(rules.get(i), inChain);
      } catch (VirtualPatch.Refused e) {
        throw new VirtualPatch.Refused(e.reason(), "regra " + i);
      }
      if (!inChain) {
        if (!seen.add(r.id())) throw new VirtualPatch.Refused(DUPLICATE_ID, "regra " + i + ": id repetido");
        ids.add(r.id());
      }
      inChain = r.chain();
    }
    if (inChain) throw new VirtualPatch.Refused(CHAIN, "a última regra termina em chain");
    return ids;
  }

  private static VirtualPatch.Refused no(String reason, String detail) {
    return new VirtualPatch.Refused(reason, detail);
  }

  private static Rule rule(String s, boolean inChain) throws VirtualPatch.Refused {
    int bytes = s.getBytes(StandardCharsets.UTF_8).length;
    if (bytes > MAX_RULE_BYTES) throw no(RULE_TOO_LARGE, bytes + " bytes");
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < 0x20 || c > 0x7e) throw no(RULE_SYNTAX, "caractere fora de ASCII imprimível");
    }
    int sp = s.indexOf(' ');
    String name = sp >= 0 ? s.substring(0, sp) : s;
    if (name.isEmpty()) throw no(RULE_SYNTAX, "diretiva vazia");
    if (!name.equals("SecRule")) throw no(FORBIDDEN_DIRECTIVE, "só SecRule");
    if (sp < 0) throw no(RULE_SYNTAX, "SecRule sem variáveis");
    String rest = skipSpaces(s.substring(sp));
    int end = rest.indexOf(' ');
    if (end < 0) throw no(RULE_SYNTAX, "SecRule sem operador");
    for (String v : rest.substring(0, end).split("\\|", -1))
      if (!VARIABLE.matcher(v).matches()) throw no(RULE_SYNTAX, "variável fora da gramática");
    String[] op = quoted(skipSpaces(rest.substring(end)));
    if (op == null) throw no(RULE_SYNTAX, "operador sem aspas");
    if (op[1].isEmpty() || op[1].charAt(0) != ' ') throw no(RULE_SYNTAX, "SecRule sem ações");
    String[] acts = quoted(skipSpaces(op[1]));
    if (acts == null || !acts[1].isEmpty()) throw no(RULE_SYNTAX, "ações sem aspas ou texto depois delas");
    operator(op[0]);
    return actions(acts[0], inChain);
  }

  private static String skipSpaces(String s) {
    int i = 0;
    while (i < s.length() && s.charAt(i) == ' ') i++;
    return s.substring(i);
  }

  /** {"conteúdo", "resto"} de "..." sem aspas internas, não vazio e sem barra no fim; null se não. */
  private static String[] quoted(String s) {
    if (s.length() < 2 || s.charAt(0) != '"') return null;
    int j = s.indexOf('"', 1);
    if (j < 0) return null;
    String content = s.substring(1, j);
    if (content.isEmpty() || content.endsWith("\\")) return null;
    return new String[] {content, s.substring(j + 1)};
  }

  private static void operator(String op) throws VirtualPatch.Refused {
    if (op.startsWith("!")) op = op.substring(1);
    if (!op.startsWith("@")) return; // @rx implícito
    String name = op.substring(1);
    int i = name.indexOf(' ');
    if (i >= 0) name = name.substring(0, i);
    if (!OPERATORS.contains(name)) throw no(FORBIDDEN_OPERATOR, "operador fora da allowlist");
  }

  private static List<String> split(String s) {
    List<String> out = new ArrayList<>();
    boolean in = false;
    int start = 0;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '\'') in = !in;
      else if (c == ',' && !in) {
        out.add(s.substring(start, i));
        start = i + 1;
      }
    }
    if (in) return null;
    out.add(s.substring(start));
    return out;
  }

  private static Rule actions(String s, boolean inChain) throws VirtualPatch.Refused {
    List<String> items = split(s);
    if (items == null) throw no(RULE_SYNTAX, "apóstrofo sem par");
    Map<String, Integer> count = new HashMap<>();
    int disruptive = 0;
    int id = 0;
    boolean chain = false;
    for (int i = 0; i < items.size(); i++) {
      String item = i > 0 ? skipSpaces(items.get(i)) : items.get(i);
      int colon = item.indexOf(':');
      String name = colon >= 0 ? item.substring(0, colon) : item;
      String val = colon >= 0 ? item.substring(colon + 1) : "";
      boolean hasVal = colon >= 0;
      if (!ACTION_NAME.matcher(name).matches()) throw no(RULE_SYNTAX, "ação fora da gramática");
      if (!ACTIONS.contains(name)) throw no(FORBIDDEN_ACTION, "ação fora da allowlist");
      if (inChain && FORBIDDEN_CHILD.contains(name)) throw no(CHAIN, "ação " + name + " numa regra encadeada");
      int n = count.merge(name, 1, Integer::sum);
      if (ONCE.contains(name) && n > 1) throw no(RULE_SYNTAX, "ação " + name + " repetida");
      if (NO_VALUE.contains(name)) {
        if (hasVal) throw no(RULE_SYNTAX, "ação " + name + " não leva valor");
        if (name.equals("deny") || name.equals("block")) disruptive++;
        if (name.equals("chain")) chain = true;
        continue;
      }
      String v = unquote(val);
      if (!hasVal || v == null) throw no(RULE_SYNTAX, "valor da ação " + name);
      switch (name) {
        case "id" -> {
          int x = DIGITS.matcher(v).matches() ? Integer.parseInt(v) : -1;
          if (x < RULE_ID_MIN || x > RULE_ID_MAX) throw no(ID_RANGE, "id fora de 9500000..9599999");
          id = x;
        }
        case "phase" -> {
          if (!v.equals("1") && !v.equals("2")) throw no(PHASE, "só phase:1 ou phase:2");
        }
        case "status" -> {
          if (!v.equals("403")) throw no(STATUS, "só status:403");
        }
        case "t" -> {
          if (!TRANSFORM.matcher(v).matches()) throw no(RULE_SYNTAX, "transformação fora da gramática");
        }
        case "severity" -> {
          if (!SEVERITY.matcher(v).matches()) throw no(RULE_SYNTAX, "severidade fora da escala");
        }
        default -> {}
      }
    }
    if (inChain) return new Rule(0, chain);
    if (!count.containsKey("id")) throw no(ID_RANGE, "regra sem id");
    if (!count.containsKey("phase")) throw no(PHASE, "regra sem phase");
    if (disruptive != 1) throw no(DISRUPTIVE, "precisa de exatamente uma ação deny ou block");
    return new Rule(id, chain);
  }

  /** 'texto' (sem apóstrofo dentro, sem barra no fim) ou valor simples sem aspas; null se não. */
  private static String unquote(String v) {
    if (v.startsWith("'")) {
      if (v.length() < 2 || !v.endsWith("'")) return null;
      String in = v.substring(1, v.length() - 1);
      if (in.isEmpty() || in.contains("'") || in.endsWith("\\")) return null;
      return in;
    }
    return BARE.matcher(v).matches() ? v : null;
  }
}
