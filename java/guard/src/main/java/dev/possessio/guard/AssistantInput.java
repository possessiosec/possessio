// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.regex.Pattern;

/**
 * Higienização do que vai para o assistente de rascunho (BK-G80): segredos e dados pessoais saem antes. Roda só
 * no plano de controle, fora do caminho da requisição. Padrões simples, sem aninhamento de quantificadores.
 */
public final class AssistantInput {
  private static final Pattern AUTH = Pattern.compile("(?im)^(.*?\\b(?:authorization|dpop|cookie|set-cookie|x-api-key))\\s*:[^\\r\\n]*");
  private static final Pattern AUTH_INLINE = Pattern.compile("(?i)\\b(authorization|dpop|cookie|set-cookie|x-api-key)\\s*:\\s*\\S+(?:\\s+\\S+)?");
  private static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_.-]+");
  private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+");
  private static final Pattern CPF = Pattern.compile("\\b\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2}\\b");
  private static final Pattern LONG_DIGITS = Pattern.compile("\\d{11,19}");

  private AssistantInput() {}

  public static String redact(String s) {
    String r = AUTH.matcher(s).replaceAll("$1: [redacted]");
    r = AUTH_INLINE.matcher(r).replaceAll("$1: [redacted]");
    r = JWT.matcher(r).replaceAll("[token]");
    r = EMAIL.matcher(r).replaceAll("[email]");
    r = CPF.matcher(r).replaceAll("[cpf]");
    return LONG_DIGITS.matcher(r).replaceAll("[number]");
  }
}
