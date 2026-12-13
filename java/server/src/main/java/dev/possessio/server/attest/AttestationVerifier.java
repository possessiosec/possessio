// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.time.Instant;
import java.util.List;

/**
 * Fachada do servidor: consome o desafio (BK-B14) antes de ler a evidência, recalcula o
 * {@code clientDataHash} (BK-B15) e chama o verificador do formato. Um formato sem verificador
 * configurado é recusado com {@code format}; nunca vira aceite sem atestação (BK-B19).
 */
public final class AttestationVerifier {
  /** Evidência como a ponte entrega: formato, bytes (objeto App Attest ou cadeia, folha primeiro) e o keyId do App Attest. */
  public record Evidence(String format, List<byte[]> evidence, String keyId) {
    public Evidence {
      evidence = evidence == null ? List.of() : List.copyOf(evidence);
    }
  }

  /** Resultado aceito; só o campo do formato vem preenchido. */
  public record Verified(String format, AppAttestResult appAttest, AndroidKeyAttestationResult androidKey) {}

  private final AttestationChallenges challenges;
  private final AppAttestVerifier appAttest;
  private final AndroidKeyAttestationVerifier androidKey;

  /** Verificadores ausentes ({@code null}) recusam o formato correspondente. */
  public AttestationVerifier(AttestationChallenges challenges, AppAttestVerifier appAttest, AndroidKeyAttestationVerifier androidKey) {
    if (challenges == null) throw new IllegalArgumentException("challenges obrigatório");
    this.challenges = challenges;
    this.appAttest = appAttest;
    this.androidKey = androidKey;
  }

  /**
   * @param jkt o thumbprint da chave DPoP da sessão
   * @param spkiS256 base64url(SHA-256(SPKI)) da chave mTLS da sessão, ou {@code null}/{@code "-"}
   */
  public Verified verify(Evidence e, String challenge, String jkt, String spkiS256, Instant now) throws AttestationException {
    challenges.consume(challenge, jkt);
    byte[] hash;
    try {
      hash = AttestationBinding.clientDataHash(challenge, jkt, spkiS256);
    } catch (IllegalArgumentException ex) {
      throw new AttestationException(AttestationException.Reason.MALFORMED);
    }
    String format = e == null ? null : e.format();
    if ("apple-appattest".equals(format) && appAttest != null) {
      if (e.evidence().size() != 1) throw new AttestationException(AttestationException.Reason.MALFORMED);
      return new Verified(format, appAttest.verify(e.evidence().get(0), e.keyId(), hash, now), null);
    }
    if ("android-key".equals(format) && androidKey != null) {
      return new Verified(format, null, androidKey.verify(e.evidence(), hash, now));
    }
    throw new AttestationException(AttestationException.Reason.FORMAT);
  }
}
