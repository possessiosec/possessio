// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Cadeias de atestação: âncoras só da configuração (BK-B18), validade na hora da verificação. */
final class Chains {
  static final int MAX_CERTS = 10;

  private Chains() {}

  static List<X509Certificate> parse(List<byte[]> ders) throws AttestationException {
    if (ders == null || ders.isEmpty() || ders.size() > MAX_CERTS) throw new AttestationException(AttestationException.Reason.MALFORMED);
    try {
      CertificateFactory cf = CertificateFactory.getInstance("X.509");
      List<X509Certificate> out = new ArrayList<>();
      for (byte[] d : ders) {
        if (d == null) throw new AttestationException(AttestationException.Reason.MALFORMED);
        out.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(d)));
      }
      return out;
    } catch (GeneralSecurityException | ClassCastException e) {
      throw new AttestationException(AttestationException.Reason.MALFORMED);
    }
  }

  static Set<TrustAnchor> anchors(List<X509Certificate> roots) {
    if (roots == null || roots.isEmpty()) throw new IllegalArgumentException("ao menos uma raiz configurada");
    Set<TrustAnchor> out = new HashSet<>();
    for (X509Certificate r : roots) out.add(new TrustAnchor(r, null));
    return out;
  }

  /** Valida folha → ... até uma âncora. Cópias de uma raiz configurada no fim da evidência saem do caminho. */
  static void verify(List<X509Certificate> chain, List<X509Certificate> roots, Set<TrustAnchor> anchors, Instant now) throws AttestationException {
    List<X509Certificate> path = new ArrayList<>(chain);
    while (path.size() > 1 && roots.contains(path.get(path.size() - 1))) path.remove(path.size() - 1);
    try {
      CertificateFactory cf = CertificateFactory.getInstance("X.509");
      PKIXParameters p = new PKIXParameters(anchors);
      p.setRevocationEnabled(false);
      p.setDate(Date.from(now));
      CertPathValidator.getInstance("PKIX").validate(cf.generateCertPath(path), p);
    } catch (GeneralSecurityException e) {
      throw new AttestationException(AttestationException.Reason.CHAIN);
    }
  }
}
