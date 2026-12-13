// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.nio.charset.StandardCharsets;

/**
 * Porta de entrada da saída do assistente (BK-G80). A saída é texto não confiável: só é aceita se for, inteira,
 * um patch na forma intermediária que o compilador aceita. Prosa, instruções, chaves extras ou ações que
 * alargam são recusadas. O resultado é um {@link PatchDraft}, sem assinatura.
 */
public final class DraftIntake {
  private DraftIntake() {}

  public static PatchDraft accept(String assistantOutput, ContractSet contracts) {
    String t = assistantOutput.strip();
    if (!t.startsWith("{") || !t.endsWith("}")) throw new CompileException("assistant output must be only the intermediate form");
    return new PatchDraft(VirtualPatch.compile(t.getBytes(StandardCharsets.UTF_8), contracts));
  }
}
