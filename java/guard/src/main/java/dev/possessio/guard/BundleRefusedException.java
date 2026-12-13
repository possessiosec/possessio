// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

/** Pacote recusado pelo verificador; o último válido continua em vigor (BK-R, BK-G90). */
public final class BundleRefusedException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  public BundleRefusedException(String message) { super(message); }
}
