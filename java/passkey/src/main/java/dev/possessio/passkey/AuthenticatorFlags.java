// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

/** Flags dos dados do autenticador WebAuthn (byte 32): UP, UV, BE e BS. */
public record AuthenticatorFlags(boolean userPresent, boolean userVerified, boolean backupEligible, boolean backupState) {
  /** Lê as flags de {@code authenticatorData} (rpIdHash de 32 bytes, flags, contador de 4 bytes). */
  public static AuthenticatorFlags fromAuthenticatorData(byte[] authenticatorData) {
    if (authenticatorData == null || authenticatorData.length < 37) throw new IllegalArgumentException("authenticatorData curto");
    int f = authenticatorData[32] & 0xff;
    return new AuthenticatorFlags((f & 0x01) != 0, (f & 0x04) != 0, (f & 0x08) != 0, (f & 0x10) != 0);
  }
}
