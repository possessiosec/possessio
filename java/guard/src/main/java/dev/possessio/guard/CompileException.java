// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.List;

/** Contrato, patch ou importação recusados pelo compilador; nada é empacotado (BK-G11, BK-G31). */
public final class CompileException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  public CompileException(String message) { super(message); }

  static CompileException of(List<String> reasons) { return new CompileException(String.join("; ", reasons)); }
}
