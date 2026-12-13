// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import dev.possessio.server.Json;
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** BK-B15..B19 contra spec/vectors/attestation.json (cadeias sintéticas, raízes de teste injetadas). */
class AttestationVectorsTest {
  static final Map<String, Object> V = load("possessio.attestation");
  static final Map<String, Object> VEC = load("possessio.vectors");

  static Map<String, Object> load(String prop) {
    try {
      return Json.parseObject(Files.readString(Path.of(System.getProperty(prop))));
    } catch (Exception e) {
      throw new IllegalStateException("vetores indisponíveis: " + prop, e);
    }
  }

  @SuppressWarnings("unchecked") static Map<String, Object> obj(Map<String, Object> m, String k) { return (Map<String, Object>) m.get(k); }
  @SuppressWarnings("unchecked") static List<Object> arr(Map<String, Object> m, String k) { return (List<Object>) m.get(k); }
  @SuppressWarnings("unchecked") static Map<String, Object> asObj(Object o) { return (Map<String, Object>) o; }

  static byte[] b64u(Object s) { return Base64.getUrlDecoder().decode((String) s); }

  static X509Certificate cert(Object b64u) {
    try {
      return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(b64u(b64u)));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static Instant at() { return Instant.ofEpochSecond((Long) V.get("verifyAt")); }

  static byte[] clientDataHash() {
    Map<String, Object> b = obj(V, "binding");
    return AttestationBinding.clientDataHash((String) b.get("challenge"), (String) b.get("jkt"), (String) b.get("spki"));
  }

  @Test
  void bindingMatchesSharedVectors() {
    for (Object o : arr(VEC, "attestBinding")) {
      Map<String, Object> c = asObj(o);
      String spki = (String) c.get("spki");
      byte[] got = AttestationBinding.clientDataHash((String) c.get("challenge"), (String) c.get("jkt"), "-".equals(spki) ? null : spki);
      assertArrayEquals(b64u(c.get("clientDataHash")), got);
    }
    assertArrayEquals(b64u(obj(V, "binding").get("clientDataHash")), clientDataHash());
  }

  @Test
  void bindingRefusesNonBase64urlInputs() {
    assertThrows(IllegalArgumentException.class, () -> AttestationBinding.clientDataHash("a.b", "jkt", null));
    assertThrows(IllegalArgumentException.class, () -> AttestationBinding.clientDataHash("abc", "j+t", null));
    assertThrows(IllegalArgumentException.class, () -> AttestationBinding.clientDataHash("", "jkt", null));
  }

  @TestFactory
  List<DynamicTest> appAttestCases() {
    Map<String, Object> a = obj(V, "appAttest");
    X509Certificate root = cert(a.get("root"));
    List<DynamicTest> out = new ArrayList<>();
    for (Object o : arr(a, "cases")) {
      Map<String, Object> c = asObj(o);
      out.add(DynamicTest.dynamicTest("appAttest " + c.get("name"), () -> {
        AppAttestVerifier v = new AppAttestVerifier(new AppAttestVerifier.Config(
            (String) a.get("teamId"), (String) a.get("bundleId"), List.of(root), (Boolean) c.get("allowDevelopment")));
        String expect = (String) c.get("expect");
        byte[] object = b64u(c.get("attestationObject"));
        String keyId = (String) c.get("keyId");
        if ("ok".equals(expect)) {
          AppAttestResult r = v.verify(object, keyId, clientDataHash(), at());
          assertEquals(keyId, r.keyId());
          assertEquals((Boolean) c.get("allowDevelopment") ? AppAttestResult.Environment.DEVELOPMENT : AppAttestResult.Environment.PRODUCTION, r.environment());
          assertEquals("possessio test receipt", new String(r.receipt(), java.nio.charset.StandardCharsets.US_ASCII));
          assertEquals(a.get("keyIdHex"), java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(AppAttestVerifier.uncompressedPoint(r.publicKey()))));
        } else {
          AttestationException e = assertThrows(AttestationException.class, () -> v.verify(object, keyId, clientDataHash(), at()));
          assertEquals(expect, e.reason().code());
          assertTrue(!e.getMessage().contains(keyId), "a mensagem não carrega evidência");
        }
      }));
    }
    return out;
  }

  @Test
  void appAttestRefusesWrongClientDataHashKeyIdAndTime() throws Exception {
    Map<String, Object> a = obj(V, "appAttest");
    Map<String, Object> valid = asObj(arr(a, "cases").get(0));
    AppAttestVerifier v = new AppAttestVerifier(new AppAttestVerifier.Config(
        (String) a.get("teamId"), (String) a.get("bundleId"), List.of(cert(a.get("root"))), false));
    byte[] object = b64u(valid.get("attestationObject"));
    String keyId = (String) valid.get("keyId");
    byte[] other = AttestationBinding.clientDataHash("b3RoZXI", (String) obj(V, "binding").get("jkt"), null);
    assertEquals("nonce", assertThrows(AttestationException.class, () -> v.verify(object, keyId, other, at())).reason().code());
    String otherKeyId = Base64.getEncoder().encodeToString(new byte[32]);
    assertEquals("keyId", assertThrows(AttestationException.class, () -> v.verify(object, otherKeyId, clientDataHash(), at())).reason().code());
    assertEquals("keyId", assertThrows(AttestationException.class, () -> v.verify(object, "not base64!", clientDataHash(), at())).reason().code());
    assertEquals("chain", assertThrows(AttestationException.class,
        () -> v.verify(object, keyId, clientDataHash(), Instant.parse("2001-01-01T00:00:00Z"))).reason().code());
    // A outra raiz de teste, configurada no lugar da certa, não serve (BK-B18).
    AppAttestVerifier wrongRoot = new AppAttestVerifier(new AppAttestVerifier.Config(
        (String) a.get("teamId"), (String) a.get("bundleId"), List.of(cert(a.get("otherRoot"))), false));
    assertEquals("chain", assertThrows(AttestationException.class, () -> wrongRoot.verify(object, keyId, clientDataHash(), at())).reason().code());
    // Outro bundle id configurado: rpId.
    AppAttestVerifier otherApp = new AppAttestVerifier(new AppAttestVerifier.Config(
        (String) a.get("teamId"), "com.example.other", List.of(cert(a.get("root"))), false));
    assertEquals("rpId", assertThrows(AttestationException.class, () -> otherApp.verify(object, keyId, clientDataHash(), at())).reason().code());
  }

  @Test
  void appAttestRefusesOversizedAndTruncatedObjects() {
    Map<String, Object> a = obj(V, "appAttest");
    AppAttestVerifier v = new AppAttestVerifier(new AppAttestVerifier.Config(
        (String) a.get("teamId"), (String) a.get("bundleId"), List.of(cert(a.get("root"))), false));
    byte[] object = b64u(asObj(arr(a, "cases").get(0)).get("attestationObject"));
    String keyId = (String) asObj(arr(a, "cases").get(0)).get("keyId");
    for (int cut : new int[] {0, 1, 10, object.length / 2, object.length - 1}) {
      byte[] t = java.util.Arrays.copyOf(object, cut);
      assertEquals("malformed", assertThrows(AttestationException.class, () -> v.verify(t, keyId, clientDataHash(), at())).reason().code(), "cut " + cut);
    }
    byte[] big = new byte[64 * 1024 + 1];
    assertEquals("malformed", assertThrows(AttestationException.class, () -> v.verify(big, keyId, clientDataHash(), at())).reason().code());
  }

  @Test
  void configRefusesMissingRootsAndBadIds() {
    assertThrows(IllegalArgumentException.class, () -> new AppAttestVerifier.Config("ABCDE12345", "com.example.a", List.of(), false));
    assertThrows(IllegalArgumentException.class, () -> new AppAttestVerifier.Config("", "com.example.a", List.of(cert(obj(V, "appAttest").get("root"))), false));
    assertThrows(IllegalArgumentException.class, () -> new AndroidKeyAttestationVerifier.Config(List.of(), false));
  }

  @TestFactory
  List<DynamicTest> keyAttestationCases() {
    Map<String, Object> k = obj(V, "keyAttestation");
    X509Certificate root = cert(k.get("root"));
    List<DynamicTest> out = new ArrayList<>();
    for (Object o : arr(k, "cases")) {
      Map<String, Object> c = asObj(o);
      out.add(DynamicTest.dynamicTest("keyAttestation " + c.get("name"), () -> {
        AndroidKeyAttestationVerifier v = new AndroidKeyAttestationVerifier(new AndroidKeyAttestationVerifier.Config(List.of(root), (Boolean) c.get("allowSoftware")));
        List<byte[]> chain = new ArrayList<>();
        for (Object e : arr(c, "chain")) chain.add(b64u(e));
        String expect = (String) c.get("expect");
        if ("ok".equals(expect)) {
          AndroidKeyAttestationResult r = v.verify(chain, clientDataHash(), at());
          assertEquals(c.get("securityLevel"), r.securityLevel().name());
          assertArrayEquals(b64u(c.get("publicKeySpki")), r.publicKey().getEncoded());
          assertEquals(c.get("verifiedBootState"), r.verifiedBootState().orElseThrow().name());
          assertEquals(c.get("deviceLocked"), r.deviceLocked().orElseThrow());
          assertEquals(200, r.attestationVersion());
        } else {
          AttestationException e = assertThrows(AttestationException.class, () -> v.verify(chain, clientDataHash(), at()));
          assertEquals(expect, e.reason().code());
        }
      }));
    }
    return out;
  }

  @Test
  void keyAttestationWithoutRootInEvidenceStillVerifiesAndEmptyChainIsMalformed() throws Exception {
    Map<String, Object> k = obj(V, "keyAttestation");
    Map<String, Object> tee = asObj(arr(k, "cases").get(0));
    AndroidKeyAttestationVerifier v = new AndroidKeyAttestationVerifier(new AndroidKeyAttestationVerifier.Config(List.of(cert(k.get("root"))), false));
    List<Object> full = arr(tee, "chain");
    List<byte[]> noRoot = List.of(b64u(full.get(0)), b64u(full.get(1)));
    assertEquals(AndroidKeyAttestationResult.SecurityLevel.TRUSTED_ENVIRONMENT, v.verify(noRoot, clientDataHash(), at()).securityLevel());
    assertEquals("malformed", assertThrows(AttestationException.class, () -> v.verify(List.of(), clientDataHash(), at())).reason().code());
    assertEquals("malformed", assertThrows(AttestationException.class, () -> v.verify(List.of(new byte[] {1, 2, 3}), clientDataHash(), at())).reason().code());
    // A raiz de App Attest não é âncora da Key Attestation.
    AndroidKeyAttestationVerifier wrong = new AndroidKeyAttestationVerifier(new AndroidKeyAttestationVerifier.Config(List.of(cert(obj(V, "appAttest").get("root"))), false));
    assertEquals("chain", assertThrows(AttestationException.class, () -> wrong.verify(noRoot, clientDataHash(), at())).reason().code());
  }

  @Test
  void everyReasonHasTheSpecCode() {
    List<String> codes = new ArrayList<>();
    for (AttestationException.Reason r : AttestationException.Reason.values()) codes.add(r.code());
    assertEquals(List.of("challenge", "malformed", "format", "chain", "nonce", "rpId", "counter", "environment", "keyId", "securityLevel"), codes);
    if (codes.size() != 10) fail();
  }
}
