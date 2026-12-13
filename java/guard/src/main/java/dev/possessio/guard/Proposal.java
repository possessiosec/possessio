// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.Map;
import java.util.Set;

/**
 * Proposta de diff de contrato (BK-G60): o conjunto atual, o proposto e a cobertura que a sustenta
 * (BK-G63). Só vira {@code enforce} por um pacote assinado: sozinha não muda nada.
 */
public final class Proposal {
  /**
   * Cobertura (BK-G63).
   *
   * @param maxShareOfOneIdentity maior fração das amostras de um campo vinda de uma só identidade, aparelho ou origem
   * @param rareValues tamanhos vistos em menos identidades que o suporte mínimo, listados para revisão
   */
  public record Coverage(long samples, long identities, long spanDays, Set<String> releases, long rareValues,
      double maxShareOfOneIdentity, boolean allSignedReleases, boolean openIncident) {}

  private final ContractSet current;
  private final ContractSet proposed;
  private final String route;
  private final Coverage coverage;
  private final int heldOutRefusals;
  private final Map<String, Integer> maxLengths;
  private final boolean widens;

  Proposal(ContractSet current, ContractSet proposed, String route, Coverage coverage, int heldOutRefusals,
      Map<String, Integer> maxLengths) {
    this.current = current; this.proposed = proposed; this.route = route; this.coverage = coverage;
    this.heldOutRefusals = heldOutRefusals; this.maxLengths = Map.copyOf(maxLengths);
    this.widens = ContractDiff.widens(current, proposed);
  }

  /** Proposta escrita por uma pessoa ou importada (sem cobertura de tráfego); útil para testar o promotor. */
  public static Proposal of(ContractSet current, ContractSet proposed, String route) {
    return new Proposal(current, proposed, route, new Coverage(0, 0, 0, Set.of(), 0, 0, true, false), 0, Map.of());
  }

  public ContractSet current() { return current; }

  public ContractSet proposed() { return proposed; }

  public String route() { return route; }

  public Coverage coverage() { return coverage; }

  /** Recusas na parte separada da janela (BK-G64); qualquer uma bloqueia a promoção. */
  public int heldOutRefusals() { return heldOutRefusals; }

  /** {@code true} se aceita algo que o atual recusa: nunca é promovida sozinha (BK-G62). */
  public boolean widens() { return widens; }

  /** {@code max_length} proposto para o campo, ou -1. */
  public int proposedMaxLength(String pointer) { return maxLengths.getOrDefault(pointer, -1); }
}
