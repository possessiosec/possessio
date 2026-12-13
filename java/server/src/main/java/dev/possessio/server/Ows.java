// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

/** Espaço em volta de um valor de cabeçalho: só SP e HTAB (RFC 9110 §5.5), nunca o String.trim() inteiro. */
final class Ows {
  private Ows() {}

  static String trim(String s) {
    int i = 0, j = s.length();
    while (i < j && (s.charAt(i) == ' ' || s.charAt(i) == '\t')) i++;
    while (j > i && (s.charAt(j - 1) == ' ' || s.charAt(j - 1) == '\t')) j--;
    return s.substring(i, j);
  }
}
