// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

/**
 * Rascunho de patch vindo do assistente (BK-G80). Já passou pelo compilador (só restringe), mas não tem
 * assinatura nem caminho para o deploy: entra num pacote só pela mão de uma pessoa com chave (BK-G81).
 */
public final class PatchDraft {
  private final VirtualPatch patch;

  PatchDraft(VirtualPatch patch) { this.patch = patch; }

  public VirtualPatch patch() { return patch; }

  /** Sempre {@code false}: o assistente não tem chave. */
  public boolean signed() { return false; }
}
