// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * BK-W6: metadados da passkey como sinal de risco para o motor de risco da implantação. Não há
 * aqui nenhum caminho que transforme passkey em prova de aparelho, e falta de atestação não é recusa.
 */
public record RiskSignals(boolean backupEligible, boolean backupState, String aaguid, Duration credentialAge, boolean attested) {
  public static RiskSignals of(AuthenticatorFlags flags, String aaguid, Duration credentialAge, boolean attested) {
    return new RiskSignals(flags.backupEligible(), flags.backupState(), aaguid, credentialAge, attested);
  }

  /** WebAuthn L3: BS ligado exige BE ligado. Inconsistência é sinal, não recusa. */
  public boolean flagsConsistent() { return backupEligible || !backupState; }

  public Map<String, Object> toMap() {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("backup_eligible", backupEligible);
    m.put("backup_state", backupState);
    m.put("flags_consistent", flagsConsistent());
    if (aaguid != null) m.put("aaguid", aaguid);
    m.put("credential_age_s", credentialAge.getSeconds());
    m.put("attested", attested);
    return Map.copyOf(m);
  }
}
