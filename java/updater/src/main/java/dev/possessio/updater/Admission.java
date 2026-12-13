// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

/**
 * O que o updater faz com um candidato. {@link Discarded} é falha de verificação: descarta e espera
 * o próximo ciclo (BK-U11). {@link Refused} é um candidato íntegro que não pode entrar sozinho
 * (confiança, chaves, migração): segue o runbook próprio (BK-U12, BK-U20, BK-U22).
 */
public sealed interface Admission {
  record Admitted(Release release) implements Admission {}

  record UpToDate(Version running) implements Admission {}

  record Discarded(String reason) implements Admission {}

  record Refused(String reason) implements Admission {}
}
