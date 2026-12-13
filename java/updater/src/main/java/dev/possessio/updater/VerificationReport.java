// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.List;

/**
 * Resultado de verificar um componente (BK-L41, BK-H20): assinatura cosign e identidade do
 * assinante, proveniência SLSA e seu nível, digest do SBOM anexado, e CVEs do scan SCA.
 */
public record VerificationReport(
    boolean signatureValid,
    String signer,
    boolean provenanceValid,
    int slsaLevel,
    String sbomDigest,
    List<Cve> cves) {
  public VerificationReport {
    cves = List.copyOf(cves);
  }
}
