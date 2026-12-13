// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

/** Propósito de um desafio WebAuthn (modelo formal {@code Suite/Passkey.lean}). */
public enum Purpose {
  LOGIN,
  STEP_UP,
  REGISTER,
}
