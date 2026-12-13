// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** BK-B18: raízes oficiais fixadas pelo SHA-256 do DER (valores copiados da spec, não do código). */
class AttestationRootsTest {
  static final String APPLE = "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932";
  static final String GOOGLE_RSA = "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc";
  static final String GOOGLE_EC = "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0";

  static String sha256(X509Certificate c) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(c.getEncoded()));
  }

  static void selfSignedCa(X509Certificate c) throws Exception {
    assertEquals(c.getSubjectX500Principal(), c.getIssuerX500Principal());
    c.verify(c.getPublicKey());
    assertTrue(c.getBasicConstraints() >= 0, "raiz precisa ser CA");
  }

  @Test
  void appleRootIsTheOfficialOne() throws Exception {
    X509Certificate r = AttestationRoots.appleAppAttestation();
    assertEquals(APPLE, sha256(r));
    assertTrue(r.getSubjectX500Principal().getName().contains("CN=Apple App Attestation Root CA"));
    assertEquals("EC", r.getPublicKey().getAlgorithm());
    selfSignedCa(r);
  }

  @Test
  void googleRootsAreTheTwoCurrentOnes() throws Exception {
    List<X509Certificate> roots = AttestationRoots.googleKeyAttestation();
    Set<String> fps = roots.stream().map(c -> { try { return sha256(c); } catch (Exception e) { throw new AssertionError(e); } }).collect(Collectors.toSet());
    assertEquals(Set.of(GOOGLE_RSA, GOOGLE_EC), fps);
    for (X509Certificate c : roots) selfSignedCa(c);
    assertThrows(UnsupportedOperationException.class, () -> roots.add(roots.get(0)));
  }

  @Test
  void rootsAreValidNow() throws Exception {
    AttestationRoots.appleAppAttestation().checkValidity();
    for (X509Certificate c : AttestationRoots.googleKeyAttestation()) c.checkValidity();
  }

  @Test
  void aCopyThatDiffersFromThePinIsRefused() {
    String pem = AttestationRoots.APPLE_APP_ATTESTATION_PEM;
    assertThrows(IllegalStateException.class, () -> AttestationRoots.load(pem, GOOGLE_RSA));
    assertThrows(IllegalStateException.class, () -> AttestationRoots.load("not a certificate", APPLE));
  }

  @Test
  void syntheticChainsDoNotReachTheOfficialRoots() throws Exception {
    var a = AttestationVectorsTest.obj(AttestationVectorsTest.V, "appAttest");
    var valid = AttestationVectorsTest.asObj(AttestationVectorsTest.arr(a, "cases").get(0));
    byte[] object = AttestationVectorsTest.b64u(valid.get("attestationObject"));
    byte[] hash = AttestationVectorsTest.b64u(AttestationVectorsTest.obj(AttestationVectorsTest.V, "binding").get("clientDataHash"));
    Instant at = Instant.ofEpochSecond(((Number) AttestationVectorsTest.V.get("verifyAt")).longValue());
    AppAttestVerifier v = new AppAttestVerifier(new AppAttestVerifier.Config((String) a.get("teamId"), (String) a.get("bundleId"),
        List.of(AttestationRoots.appleAppAttestation()), false));
    AttestationException e = assertThrows(AttestationException.class, () -> v.verify(object, (String) valid.get("keyId"), hash, at));
    assertEquals("chain", e.reason().code());
  }
}
