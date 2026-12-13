// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;

/** Chaves, certificados e JWS de teste. Nada aqui vem de ambiente real. */
final class Fixtures {
  private Fixtures() {}

  static final KeyPair EDGE = ec();
  static final KeyPair OTHER = ec();

  static KeyPair ec() {
    try {
      KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
      g.initialize(new ECGenParameterSpec("secp256r1"));
      return g.generateKeyPair();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static String b64u(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

  static String b64u(String s) { return b64u(s.getBytes(StandardCharsets.UTF_8)); }

  static byte[] unsigned(BigInteger v, int len) {
    byte[] b = v.toByteArray();
    byte[] out = new byte[len];
    int copy = Math.min(len, b.length);
    System.arraycopy(b, b.length - copy, out, len - copy, copy);
    return out;
  }

  static String ecJwk(String kid, KeyPair kp) {
    ECPublicKey k = (ECPublicKey) kp.getPublic();
    return "{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"" + kid + "\",\"alg\":\"ES256\",\"use\":\"sig\",\"x\":\""
        + b64u(unsigned(k.getW().getAffineX(), 32)) + "\",\"y\":\"" + b64u(unsigned(k.getW().getAffineY(), 32)) + "\"}";
  }

  static String jwks(String... keys) { return "{\"keys\":[" + String.join(",", keys) + "]}"; }

  /** JWS compacto ES256 com header e payload exatamente como dados. */
  static String jws(String header, String payload, KeyPair kp) {
    try {
      String input = b64u(header) + "." + b64u(payload);
      Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
      s.initSign(kp.getPrivate());
      s.update(input.getBytes(StandardCharsets.US_ASCII));
      return input + "." + b64u(s.sign());
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static X509Certificate cert(String name) {
    try (InputStream in = Fixtures.class.getResourceAsStream("/" + name + ".pem")) {
      return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static String der64(X509Certificate c) {
    try {
      return Base64.getEncoder().encodeToString(c.getEncoded());
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static String x5t(X509Certificate c) {
    try {
      return b64u(MessageDigest.getInstance("SHA-256").digest(c.getEncoded()));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static final Instant NOW = Instant.parse("2026-11-28T12:00:00Z");

  static Clock clock() { return Clock.fixed(NOW, ZoneOffset.UTC); }

  static Clock clockPlus(Duration d) { return Clock.fixed(NOW.plus(d), ZoneOffset.UTC); }
}
