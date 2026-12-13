// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Opções {@code --nome valor}, {@code --nome=valor} e chaves booleanas; opção desconhecida é erro. */
final class Args {
  /** Uso incorreto: código de saída 2. */
  static final class UsageException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    UsageException(String message) { super(message); }
  }

  private final Map<String, List<String>> values = new LinkedHashMap<>();
  private final List<String> positional = new ArrayList<>();

  Args(List<String> args, Set<String> withValue, Set<String> switches) {
    for (int i = 0; i < args.size(); i++) {
      String a = args.get(i);
      if (!a.startsWith("--")) {
        positional.add(a);
        continue;
      }
      String name = a.substring(2);
      String value = null;
      int eq = name.indexOf('=');
      if (eq >= 0) {
        value = name.substring(eq + 1);
        name = name.substring(0, eq);
      }
      if (switches.contains(name)) {
        if (value != null) throw new UsageException("--" + name + " takes no value");
        values.computeIfAbsent(name, k -> new ArrayList<>()).add("true");
      } else if (withValue.contains(name)) {
        if (value == null) {
          if (i + 1 >= args.size()) throw new UsageException("--" + name + " needs a value");
          value = args.get(++i);
        }
        values.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
      } else {
        throw new UsageException("unknown option --" + name);
      }
    }
  }

  Optional<String> get(String name) {
    List<String> v = values.get(name);
    if (v == null) return Optional.empty();
    if (v.size() > 1) throw new UsageException("--" + name + " given more than once");
    return Optional.of(v.get(0));
  }

  List<String> all(String name) { return values.getOrDefault(name, List.of()); }

  boolean has(String name) { return values.containsKey(name); }

  List<String> positional() { return positional; }

  int intValue(String name, int dflt) {
    Optional<String> v = get(name);
    if (v.isEmpty()) return dflt;
    try {
      return Integer.parseInt(v.get());
    } catch (NumberFormatException e) {
      throw new UsageException("--" + name + " must be a number");
    }
  }
}
