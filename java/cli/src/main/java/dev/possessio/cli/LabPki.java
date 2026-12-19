// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Material de laboratório gerado localmente (BK-L12): todo subject leva {@code LAB}, a validade é de
 * no máximo 30 dias e o gate em produção recusa esses certificados. A CA de aparelhos (raiz e duas
 * intermediárias sobrepostas) é separada da CA de infraestrutura (edge, saltos internos). As CAs e os certificados de
 * servidor são P-384 com ecdsa-with-SHA384 (S-0064); o aparelho de exemplo segue P-256, como a chave de hardware do
 * Secure Enclave e do StrongBox.
 */
public final class LabPki {
  /** Validade máxima de qualquer item de laboratório. */
  public static final Duration MAX_VALIDITY = Duration.ofDays(30);
  static final String ORG = "Possessio LAB";

  private static final String OID_EC_SHA256 = "1.2.840.10045.4.3.2";
  private static final String OID_EC_SHA384 = "1.2.840.10045.4.3.3";

  /** Um certificado emitido com a sua chave. */
  public record Issued(String name, String subject, byte[] der, KeyPair key) {
    public Issued {
      der = der.clone();
    }

    @Override
    public byte[] der() { return der.clone(); }
  }

  private final List<Issued> all = new ArrayList<>();
  private Issued deviceRoot;
  private Issued deviceI1;
  private Issued deviceI2;
  private Issued infraRoot;
  private Issued edgeServer;
  private Issued sampleDevice;
  private Issued hopCa;
  private Issued balancerClient;
  private Issued gateCaller;
  private Issued gateServer;
  private byte[] deviceCrl2;
  private Instant generatedAt;
  private KeyPair assertionKey;
  private byte[] deviceCrl;

  private LabPki() {}

  /** Gera tudo a partir de {@code now}; {@code hosts} vão no SAN do certificado do edge. */
  public static LabPki generate(Instant now, SecureRandom random, List<String> hosts) {
    try {
      LabPki p = new LabPki();
      p.generatedAt = now;
      Instant start = now.minus(Duration.ofMinutes(5));
      Instant end = now.plus(MAX_VALIDITY).minus(Duration.ofMinutes(5));
      p.deviceRoot = p.ca("device-root", "Possessio LAB Device Root", null, start, end, random, 1);
      // Duas intermediárias com janelas sobrepostas, para ensaiar a rotação I1 → I2 (BK-L20).
      p.deviceI1 = p.ca("device-intermediate-1", "Possessio LAB Device I1", p.deviceRoot, start, end, random, 0);
      p.deviceI2 = p.ca("device-intermediate-2", "Possessio LAB Device I2", p.deviceRoot, start, end, random, 0);
      p.infraRoot = p.ca("infra-root", "Possessio LAB Infrastructure Root", null, start, end, random, 1);
      p.edgeServer = p.leaf("edge-server", hosts.isEmpty() ? "edge" : hosts.get(0), p.infraRoot, start, end, random, hosts, true);
      p.sampleDevice = p.leaf("sample-device", "sample-device", p.deviceI1, start, end, random, List.of(), false, ecKey(random, "secp256r1"));
      p.hopCa = p.ca("hop-ca", "Possessio LAB Hop CA", null, start, end, random, 0);
      p.balancerClient = p.leaf("balancer-client", "balancer", p.hopCa, start, end, random, List.of("balancer.lab.internal"), false);
      p.gateCaller = p.leaf("gate-caller-envoy", "envoy-edge", p.infraRoot, start, end, random,
          List.of("envoy.lab.internal", "spiffe://lab.internal/envoy-edge"), false);
      p.gateServer = p.leaf("gate-server", "gate", p.infraRoot, start, end, random, List.of("gate"), true);
      p.assertionKey = ecKey(random);
      p.deviceCrl = p.crl(p.deviceI1, start, end, random);
      p.deviceCrl2 = p.crl(p.deviceI2, start, end, random);
      return p;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("lab PKI generation failed", e);
    }
  }

  public List<Issued> all() { return List.copyOf(all); }

  public Issued deviceRoot() { return deviceRoot; }

  public Issued deviceIntermediate1() { return deviceI1; }

  public Issued deviceIntermediate2() { return deviceI2; }

  public Issued infraRoot() { return infraRoot; }

  public Issued edgeServer() { return edgeServer; }

  public Issued sampleDevice() { return sampleDevice; }

  public Issued hopCa() { return hopCa; }

  public Issued balancerClient() { return balancerClient; }

  public Issued gateCaller() { return gateCaller; }

  /** Certificado do listener de decisão do gate (Envoy chama o gate por mTLS, BK-X20). */
  public Issued gateServer() { return gateServer; }

  /** CRL vazia da I2. */
  public byte[] deviceCrl2() { return deviceCrl2.clone(); }

  /** Chave de assinatura do {@code Possessio-Context} do gate de laboratório. */
  public KeyPair assertionKey() { return assertionKey; }

  /** CRL vazia da I1, sem Issuing Distribution Point (o BoringSSL recusa a CRL com IDP). */
  public byte[] deviceCrl() { return deviceCrl.clone(); }

  // ---------------------------------------------------------------- emissão

  static KeyPair ecKey(SecureRandom random) throws GeneralSecurityException { return ecKey(random, "secp256r1"); }

  /** Chave de CA ou de servidor: P-384 (S-0064). */
  static KeyPair caKey(SecureRandom random) throws GeneralSecurityException { return ecKey(random, "secp384r1"); }

  static KeyPair ecKey(SecureRandom random, String curve) throws GeneralSecurityException {
    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
    g.initialize(new ECGenParameterSpec(curve), random);
    return g.generateKeyPair();
  }

  private static boolean isP384(KeyPair k) {
    return ((java.security.interfaces.ECPublicKey) k.getPublic()).getParams().getCurve().getField().getFieldSize() == 384;
  }

  /** ecdsa-with-SHA384 para chave P-384 e ecdsa-with-SHA256 para P-256: o hash acompanha a curva de quem assina. */
  private static byte[] algorithm(KeyPair signer) { return Der.seq(Der.oid(isP384(signer) ? OID_EC_SHA384 : OID_EC_SHA256)); }

  private static byte[] name(String cn) {
    return Der.seq(
        Der.set(Der.seq(Der.oid("2.5.4.10"), Der.utf8(ORG))),
        Der.set(Der.seq(Der.oid("2.5.4.3"), Der.utf8(cn.contains("LAB") ? cn : cn + " LAB"))));
  }

  private static String subjectText(String cn) { return "CN=" + (cn.contains("LAB") ? cn : cn + " LAB") + ",O=" + ORG; }

  private static byte[] keyId(PublicKey k) throws GeneralSecurityException {
    return Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(k.getEncoded()), 20);
  }

  private static byte[] ext(String oid, boolean critical, byte[] value) {
    return critical ? Der.seq(Der.oid(oid), Der.bool(true), Der.octets(value)) : Der.seq(Der.oid(oid), Der.octets(value));
  }

  private static BigInteger serial(SecureRandom r) { return new BigInteger(127, r).setBit(126); }

  private Issued ca(String file, String cn, Issued issuer, Instant from, Instant to, SecureRandom r, int pathLen)
      throws GeneralSecurityException {
    KeyPair kp = caKey(r);
    KeyPair signer = issuer == null ? kp : issuer.key();
    byte[] issuerName = issuer == null ? name(cn) : name(issuerCn(issuer));
    byte[] exts = Der.seq(
        ext("2.5.29.19", true, Der.seq(Der.bool(true), Der.integer(pathLen))),
        ext("2.5.29.15", true, Der.flags(5, 6)), // keyCertSign, cRLSign
        ext("2.5.29.14", false, Der.octets(keyId(kp.getPublic()))),
        ext("2.5.29.35", false, Der.seq(Der.implicitPrimitive(0, keyId(signer.getPublic())))));
    Issued c = new Issued(file, subjectText(cn), sign(issuerName, name(cn), kp.getPublic(), signer, from, to, r, exts), kp);
    all.add(c);
    return c;
  }

  private Issued leaf(String file, String cn, Issued issuer, Instant from, Instant to, SecureRandom r, List<String> dns, boolean server)
      throws GeneralSecurityException {
    return leaf(file, cn, issuer, from, to, r, dns, server, caKey(r));
  }

  private Issued leaf(String file, String cn, Issued issuer, Instant from, Instant to, SecureRandom r, List<String> dns, boolean server,
                      KeyPair kp) throws GeneralSecurityException {
    List<byte[]> e = new ArrayList<>();
    e.add(ext("2.5.29.19", true, Der.seq()));
    e.add(ext("2.5.29.15", true, Der.flags(0))); // digitalSignature
    e.add(ext("2.5.29.37", false, Der.seq(Der.oid(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2"))));
    e.add(ext("2.5.29.14", false, Der.octets(keyId(kp.getPublic()))));
    e.add(ext("2.5.29.35", false, Der.seq(Der.implicitPrimitive(0, keyId(issuer.key().getPublic())))));
    if (!dns.isEmpty()) {
      // DNS (tag 2) ou URI (tag 6) para identidades SPIFFE.
      byte[][] names = dns.stream()
          .map(d -> Der.implicitPrimitive(d.contains("://") ? 6 : 2, d.getBytes(java.nio.charset.StandardCharsets.US_ASCII)))
          .toArray(byte[][]::new);
      e.add(ext("2.5.29.17", false, Der.seq(names)));
    }
    Issued c = new Issued(file, subjectText(cn), sign(name(issuerCn(issuer)), name(cn), kp.getPublic(), issuer.key(), from, to, r,
        Der.seq(e.toArray(byte[][]::new))), kp);
    all.add(c);
    return c;
  }

  private static String issuerCn(Issued issuer) {
    String s = issuer.subject();
    return s.substring(3, s.indexOf(",O="));
  }

  private static byte[] sign(byte[] issuer, byte[] subject, PublicKey pub, KeyPair signer, Instant from, Instant to,
                             SecureRandom r, byte[] extensions) throws GeneralSecurityException {
    byte[] alg = algorithm(signer);
    byte[] tbs = Der.seq(
        Der.explicit(0, Der.integer(2)),
        Der.integer(serial(r)),
        alg,
        issuer,
        Der.seq(Der.time(from), Der.time(to)),
        subject,
        pub.getEncoded(),
        Der.explicit(3, extensions));
    return Der.seq(tbs, alg, Der.bitString(signature(tbs, signer)));
  }

  private static byte[] signature(byte[] data, KeyPair signer) throws GeneralSecurityException {
    Signature s = Signature.getInstance(isP384(signer) ? "SHA384withECDSA" : "SHA256withECDSA");
    s.initSign(signer.getPrivate());
    s.update(data);
    return s.sign();
  }

  /** CRL com Issuing Distribution Point, de uma CA à parte, só para testar o {@code doctor}. */
  byte[] crlWithIdpForTest() {
    try {
      Instant t = generatedAt;
      Issued other = ca("other-ca", "Possessio LAB Other CA", null, t.minus(Duration.ofDays(1)), t.plus(Duration.ofDays(20)), new SecureRandom(), 0);
      all.remove(other);
      return crl(other, t.minus(Duration.ofDays(1)), t.plus(Duration.ofDays(20)), new SecureRandom(), true);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Outra CRL da I1 com o {@code cRLNumber} escolhido, só para testar o {@code doctor} (BK-A27). */
  byte[] deviceCrlForTest(long number, Instant thisUpdate) {
    try {
      return crl(deviceI1, thisUpdate, thisUpdate.plus(MAX_VALIDITY), new SecureRandom(), false, number);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  private byte[] crl(Issued issuer, Instant thisUpdate, Instant end, SecureRandom r) throws GeneralSecurityException {
    return crl(issuer, thisUpdate, end, r, false);
  }

  private byte[] crl(Issued issuer, Instant thisUpdate, Instant end, SecureRandom r, boolean idp) throws GeneralSecurityException {
    return crl(issuer, thisUpdate, end, r, idp, 1);
  }

  private byte[] crl(Issued issuer, Instant thisUpdate, Instant end, SecureRandom r, boolean idp, long number)
      throws GeneralSecurityException {
    byte[] alg = algorithm(issuer.key());
    Instant next = thisUpdate.plus(Duration.ofDays(7)).isBefore(end) ? thisUpdate.plus(Duration.ofDays(7)) : end;
    byte[] exts = Der.seq(
        ext("2.5.29.35", false, Der.seq(Der.implicitPrimitive(0, keyId(issuer.key().getPublic())))),
        ext("2.5.29.20", false, Der.integer(number)),
        // IDP com distributionPoint fullName URI; nunca usado fora do teste.
        idp ? ext("2.5.29.28", true, Der.seq(Der.explicit(0, Der.explicit(0, Der.implicitPrimitive(6, "http://crl.example.com/i.crl".getBytes(java.nio.charset.StandardCharsets.US_ASCII)))))) : new byte[0]);
    byte[] tbs = Der.seq(Der.integer(1), alg, name(issuerCn(issuer)), Der.time(thisUpdate), Der.time(next), Der.explicit(0, exts));
    return Der.seq(tbs, alg, Der.bitString(signature(tbs, issuer.key())));
  }
}
