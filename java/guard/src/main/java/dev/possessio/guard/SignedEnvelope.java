// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Carga canônica com assinaturas ES256 (P-256, formato P1363) de um ou mais papéis: {@code human},
 * {@code control_plane} ou {@code pipeline}. Usada no manifesto de release (BK-G50) e no pacote do guard
 * (BK-G81, BK-R). A carga é assinada como está; o verificador nunca reserializa.
 */
public final class SignedEnvelope {
  /** Uma assinatura: quem ({@code kid}), em que papel, e os 64 bytes em base64url. */
  public record Sig(String kid, String role, String value) {}

  private final byte[] payload;
  private final List<Sig> signatures;

  private SignedEnvelope(byte[] payload, List<Sig> sigs) {
    this.payload = payload.clone();
    this.signatures = List.copyOf(sigs);
  }

  public static SignedEnvelope unsigned(byte[] payload) { return new SignedEnvelope(payload, List.of()); }

  public byte[] payload() { return payload.clone(); }

  public List<Sig> signatures() { return signatures; }

  /** Nova cópia com mais uma assinatura. */
  public SignedEnvelope sign(String kid, String role, PrivateKey key) {
    try {
      Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
      s.initSign(key);
      s.update(payload);
      List<Sig> out = new ArrayList<>(signatures);
      out.add(new Sig(kid, role, Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign())));
      return new SignedEnvelope(payload, out);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Mesma carga com outra lista de assinaturas (para testes de adulteração e para o transporte). */
  public SignedEnvelope withSignatures(List<Sig> sigs) { return new SignedEnvelope(payload, sigs); }

  /** {@code kid}s distintos com assinatura válida no papel dado, contra as chaves confiáveis desse papel. */
  public List<String> validSigners(String role, Map<String, PublicKey> trusted) {
    List<String> out = new ArrayList<>();
    for (Sig g : signatures) {
      if (!g.role().equals(role) || out.contains(g.kid())) continue;
      PublicKey k = trusted.get(g.kid());
      if (k == null) continue;
      try {
        Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
        s.initVerify(k);
        s.update(payload);
        if (s.verify(Base64.getUrlDecoder().decode(g.value()))) out.add(g.kid());
      } catch (GeneralSecurityException | IllegalArgumentException e) {
        // assinatura inválida não conta
      }
    }
    return out;
  }
}
