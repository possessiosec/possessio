// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class LabPkiTest {
  static final LabPki PKI = LabPki.generate(TestIo.NOW, new SecureRandom(), List.of("api.example.com"));

  static X509Certificate parse(byte[] der) throws Exception {
    return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
  }

  @Test
  void everyCertificateIsLabelledLabAndShortLived() throws Exception {
    // BK-L12: LAB no subject e validade de no máximo 30 dias.
    for (LabPki.Issued c : PKI.all()) {
      X509Certificate x = parse(c.der());
      assertTrue(x.getSubjectX500Principal().getName().contains("LAB"), x.getSubjectX500Principal().getName());
      long days = Duration.between(x.getNotBefore().toInstant(), x.getNotAfter().toInstant()).toDays();
      assertTrue(days <= 30, c.name() + " valid for " + days + " days");
      x.checkValidity(Date.from(TestIo.NOW));
    }
  }

  @Test
  void deviceChainValidatesThroughEitherIntermediate() throws Exception {
    X509Certificate root = parse(PKI.deviceRoot().der());
    for (LabPki.Issued inter : List.of(PKI.deviceIntermediate1(), PKI.deviceIntermediate2())) {
      X509Certificate i = parse(inter.der());
      i.verify(root.getPublicKey());
      assertTrue(i.getBasicConstraints() >= 0, "intermediate is a CA");
    }
    X509Certificate leaf = parse(PKI.sampleDevice().der());
    var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(leaf, parse(PKI.deviceIntermediate1().der())));
    PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
    params.setRevocationEnabled(false);
    params.setDate(Date.from(TestIo.NOW));
    CertPathValidator.getInstance("PKIX").validate(path, params);
    assertTrue(leaf.getExtendedKeyUsage().contains("1.3.6.1.5.5.7.3.2"), "device certificate is for client auth");
  }

  @Test
  void edgeCertificateComesFromTheInfrastructureCaNotTheDeviceCa() throws Exception {
    X509Certificate edge = parse(PKI.edgeServer().der());
    edge.verify(parse(PKI.infraRoot().der()).getPublicKey());
    assertFalse(PKI.infraRoot().subject().equals(PKI.deviceRoot().subject()));
    assertTrue(edge.getSubjectAlternativeNames().stream().anyMatch(s -> s.get(1).equals("api.example.com")));
    assertTrue(edge.getExtendedKeyUsage().contains("1.3.6.1.5.5.7.3.1"));
  }

  @Test
  void crlIsSignedHasNoIdpAndAFutureNextUpdate() throws Exception {
    X509CRL crl = (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(new ByteArrayInputStream(PKI.deviceCrl()));
    crl.verify(parse(PKI.deviceIntermediate1().der()).getPublicKey());
    assertNull(crl.getExtensionValue("2.5.29.28"), "no Issuing Distribution Point");
    assertTrue(crl.getNextUpdate().after(Date.from(TestIo.NOW)));
    assertEquals(parse(PKI.deviceIntermediate1().der()).getSubjectX500Principal(), crl.getIssuerX500Principal());
  }

  @Test
  void pemEncodingIsParseable() throws Exception {
    String pem = Pem.certificate(PKI.edgeServer().der());
    assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----\n"));
    assertEquals(parse(PKI.edgeServer().der()), parse(Pem.decode(pem).get(0)));
    assertTrue(Pem.privateKey(PKI.edgeServer().key().getPrivate()).startsWith("-----BEGIN PRIVATE KEY-----"));
  }
}
