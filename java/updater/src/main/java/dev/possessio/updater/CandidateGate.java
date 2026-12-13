// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Decide se um release do canal pode começar um ciclo automático. Tudo aqui acontece antes de
 * qualquer mudança na pilha em execução: o resultado é só uma decisão.
 */
public final class CandidateGate {
  /** Nível mínimo de proveniência SLSA (BK-H20). */
  public static final int MIN_SLSA_LEVEL = 3;

  /** Esquemas aceitos para referência de chave de assinatura: o material fica no KMS/HSM. */
  private static final List<String> KEY_REF_SCHEMES =
      List.of("kms:", "awskms:", "gcpkms:", "azurekms:", "hashivault:", "pkcs11:");

  private final Ports.ReleaseVerifier verifier;
  private final String expectedSigner;

  public CandidateGate(Ports.ReleaseVerifier verifier, String expectedSigner) {
    this.verifier = Objects.requireNonNull(verifier, "verifier");
    if (expectedSigner == null || expectedSigner.isBlank())
      throw new IllegalArgumentException("identidade do assinante esperado vazia");
    this.expectedSigner = expectedSigner;
  }

  /**
   * @param running o lock em execução (N)
   * @param previous o lock bom anterior (N-1), se houver
   * @param lastIndexVersion a maior versão de índice já aceita
   * @param bad versões marcadas ruins para a organização (BK-U43)
   */
  public Admission admit(
      Release r,
      Lock running,
      Optional<Lock> previous,
      long lastIndexVersion,
      Set<Version> bad,
      Instant now) {
    // BK-L44: índice vencido ou revertido não é fonte de versão.
    if (!now.isBefore(r.indexExpires())) return new Admission.Discarded("índice do canal vencido (BK-L44)");
    if (r.indexVersion() < lastIndexVersion)
      return new Admission.Discarded("índice do canal revertido (BK-L44)");
    if (r.version().equals(running.version())) return new Admission.UpToDate(running.version());
    if (!r.version().isAfter(running.version()))
      return new Admission.Discarded("versão anterior à que está rodando (BK-L44)");
    if (bad.contains(r.version()))
      return new Admission.Discarded("versão marcada ruim para a organização (BK-U43)");

    // BK-U11: assinatura, proveniência, SBOM e CVE de cada componente.
    for (Component c : r.lock().components().values()) {
      VerificationReport v = verifier.verify(c);
      String who = "componente " + c.name();
      if (!v.signatureValid()) return new Admission.Discarded(who + ": assinatura inválida (BK-U11)");
      if (!expectedSigner.equals(v.signer()))
        return new Admission.Discarded(who + ": assinante inesperado " + v.signer() + " (BK-U11)");
      if (!v.provenanceValid() || v.slsaLevel() < MIN_SLSA_LEVEL)
        return new Admission.Discarded(who + ": proveniência SLSA ausente ou abaixo de L3 (BK-U11)");
      if (!c.sbomDigest().equals(v.sbomDigest()))
        return new Admission.Discarded(who + ": SBOM ausente ou diferente do lock (BK-U11)");
      for (Cve cve : v.cves())
        if (cve.critical())
          return new Admission.Discarded(who + ": CVE crítica " + cve.id() + " (BK-U11)");
    }

    // BK-U12: confiança e chaves nunca mudam num ciclo automático.
    List<String> trust = r.lock().trust().changedFrom(running.trust());
    if (!trust.isEmpty())
      return new Admission.Refused("muda " + String.join(", ", trust) + "; use o runbook de rotação (BK-U12)");
    if (!r.lock().keyRefs().equals(running.keyRefs()))
      return new Admission.Refused("muda chaves de assinatura; use o runbook de rotação (BK-U12)");
    // BK-U20: a pilha verde usa as chaves pelo mesmo KMS, nunca o material.
    for (String ref : r.lock().keyRefs())
      if (KEY_REF_SCHEMES.stream().noneMatch(ref::startsWith))
        return new Admission.Refused("chave fora de KMS/HSM: " + ref + " (BK-U20)");

    // BK-U22: expand/contract compatível com N e N-1.
    Set<String> inUse = new HashSet<>(running.schemaRequires());
    previous.ifPresent(p -> inUse.addAll(p.schemaRequires()));
    for (Migration.Change ch : r.migration().changes())
      if (ch.op() != Migration.Op.ADD && inUse.contains(ch.element()))
        return new Admission.Refused(
            "migração "
                + ch.op().name().toLowerCase(java.util.Locale.ROOT)
                + " de "
                + ch.element()
                + " quebra N ou N-1 (BK-U22)");

    return new Admission.Admitted(r);
  }
}
