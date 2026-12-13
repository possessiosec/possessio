// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.assertion;

import dev.possessio.server.Jwk;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;

/** Chave de asserção em memória. Só laboratório e testes: em produção use KMS ou HSM (BK-X12, ST-04). */
public final class LocalAssertionKey implements AssertionKey {
  private final String kid;
  private final ECPublicKey publicKey;
  private final PrivateKey privateKey;

  public LocalAssertionKey(String kid, ECPublicKey publicKey, PrivateKey privateKey) {
    this.kid = Objects.requireNonNull(kid, "kid");
    this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
    this.privateKey = Objects.requireNonNull(privateKey, "privateKey");
  }

  /** A partir de um JWK EC P-256 privado ({@code kty}, {@code crv}, {@code x}, {@code y}, {@code d}). */
  public static LocalAssertionKey fromJwk(String kid, Map<String, Object> jwk) {
    Object d = jwk.get("d");
    if (!(d instanceof String ds)) throw new IllegalArgumentException("JWK sem d");
    Map<String, Object> pub = Map.of("kty", jwk.get("kty"), "crv", jwk.get("crv"), "x", jwk.get("x"), "y", jwk.get("y"));
    ECPublicKey pk = Jwk.p256PublicKey(pub);
    try {
      AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
      ap.init(new ECGenParameterSpec("secp256r1"));
      ECParameterSpec params = ap.getParameterSpec(ECParameterSpec.class);
      BigInteger s = new BigInteger(1, Base64.getUrlDecoder().decode(ds));
      PrivateKey priv = KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(s, params));
      return new LocalAssertionKey(kid, pk, priv);
    } catch (GeneralSecurityException e) {
      throw new IllegalArgumentException("JWK privado inválido", e);
    }
  }

  @Override
  public String kid() { return kid; }

  @Override
  public ECPublicKey publicKey() { return publicKey; }

  @Override
  public byte[] sign(byte[] input) {
    try {
      Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
      s.initSign(privateKey);
      s.update(input);
      return s.sign();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("falha ao assinar", e);
    }
  }

  @Override
  public String toString() { return "LocalAssertionKey[" + kid + "]"; }
}
