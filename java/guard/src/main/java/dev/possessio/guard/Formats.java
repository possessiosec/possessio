// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.Set;

/** Formatos de campo do contrato (BK-G10). Todos checam o texto inteiro, sem normalizar. */
final class Formats {
  private Formats() {}

  static final Set<String> KNOWN = Set.of("uuid", "date", "date-time", "cpf");
  private static final LinearRegex UUID = LinearRegex.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
  private static final LinearRegex DATE = LinearRegex.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");
  private static final LinearRegex DATE_TIME =
      LinearRegex.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})");
  private static final LinearRegex CPF = LinearRegex.compile("[0-9]{11}|[0-9]{3}\\.[0-9]{3}\\.[0-9]{3}-[0-9]{2}");
  private static final DateTimeFormatter STRICT_DATE = DateTimeFormatter.ofPattern("uuuu-MM-dd").withResolverStyle(ResolverStyle.STRICT);

  static boolean check(String format, String v) {
    switch (format) {
      case "uuid": return UUID.matches(v);
      case "date":
        if (!DATE.matches(v)) return false;
        try { LocalDate.parse(v, STRICT_DATE); return true; } catch (DateTimeParseException e) { return false; }
      case "date-time":
        if (!DATE_TIME.matches(v)) return false;
        try { OffsetDateTime.parse(v); LocalDate.parse(v.substring(0, 10), STRICT_DATE); return true; }
        catch (DateTimeParseException e) { return false; }
      case "cpf": return CPF.matches(v) && cpfDigits(v.replace(".", "").replace("-", ""));
      default: throw new IllegalStateException("formato desconhecido");
    }
  }

  /** Dígitos verificadores do CPF; sequências repetidas (111.111.111-11) são recusadas. */
  static boolean cpfDigits(String d) {
    if (d.chars().distinct().count() == 1) return false;
    for (int pos = 9; pos <= 10; pos++) {
      int sum = 0;
      for (int k = 0; k < pos; k++) sum += (d.charAt(k) - '0') * (pos + 1 - k);
      int dv = (sum * 10) % 11;
      if (dv == 10) dv = 0;
      if (dv != d.charAt(pos) - '0') return false;
    }
    return true;
  }
}
