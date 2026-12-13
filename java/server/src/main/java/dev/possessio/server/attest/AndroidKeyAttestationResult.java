// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.security.PublicKey;
import java.util.Optional;

/** Key Attestation aceita (BK-B17): nível de segurança, chave atestada e, se houver, o estado do boot. */
public record AndroidKeyAttestationResult(SecurityLevel securityLevel, PublicKey publicKey, int attestationVersion,
    Optional<VerifiedBootState> verifiedBootState, Optional<Boolean> deviceLocked) {
  /** {@code attestationSecurityLevel} da extensão. */
  public enum SecurityLevel { SOFTWARE, TRUSTED_ENVIRONMENT, STRONG_BOX }

  /** {@code RootOfTrust.verifiedBootState}. */
  public enum VerifiedBootState { VERIFIED, SELF_SIGNED, UNVERIFIED, FAILED }
}
