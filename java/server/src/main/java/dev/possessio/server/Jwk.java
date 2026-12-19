// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/** Utilidades de JWK: thumbprint RFC 7638 e importação estrita de chave pública P-256 e P-384. */
public final class Jwk {
  private Jwk() {}

  static final ECParameterSpec P256 = curve("secp256r1");
  static final ECParameterSpec P384 = curve("secp384r1");

  private static ECParameterSpec curve(String name) {
    try {
      AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
      ap.init(new ECGenParameterSpec(name));
      return ap.getParameterSpec(ECParameterSpec.class);
    } catch (GeneralSecurityException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  /** JWK Thumbprint SHA-256 (RFC 7638) para EC, RSA e OKP. */
  public static String thumbprint(Map<String, Object> jwk) {
    Object kty = jwk.get("kty");
    List<String> members;
    if ("EC".equals(kty)) members = List.of("crv", "kty", "x", "y");
    else if ("RSA".equals(kty)) members = List.of("e", "kty", "n");
    else if ("OKP".equals(kty)) members = List.of("crv", "kty", "x");
    else throw new IllegalArgumentException("kty não suportado");
    StringBuilder sb = new StringBuilder("{");
    for (String m : members) {
      if (!(jwk.get(m) instanceof String v)) throw new IllegalArgumentException("membro obrigatório ausente");
      if (sb.length() > 1) sb.append(',');
      sb.append('"').append(m).append("\":\"").append(escape(v)).append('"');
    }
    sb.append('}');
    return b64(sha256(sb.toString().getBytes(StandardCharsets.UTF_8)));
  }

  /**
   * Importa uma chave pública EC P-256 de um JWK. Recusa membros privados, tamanhos
   * errados e pontos fora da curva.
   */
  public static ECPublicKey p256PublicKey(Object value) { return ecPublicKey(value, "P-256", P256, 32); }

  /** Importa uma chave pública EC P-384 de um JWK, com as mesmas recusas de {@link #p256PublicKey} (S-0064). */
  public static ECPublicKey p384PublicKey(Object value) { return ecPublicKey(value, "P-384", P384, 48); }

  /**
   * Importa a chave EC que o algoritmo JWS fixa: ES256 só com P-256 e ES384 só com P-384. A curva vem do alg aceito,
   * nunca do jwk sozinho (BK-CA02).
   */
  public static ECPublicKey ecPublicKeyFor(String alg, Object value) {
    if ("ES256".equals(alg)) return p256PublicKey(value);
    if ("ES384".equals(alg)) return p384PublicKey(value);
    throw new IllegalArgumentException("alg sem curva");
  }

  private static ECPublicKey ecPublicKey(Object value, String crv, ECParameterSpec spec, int size) {
    if (!(value instanceof Map<?, ?> jwk)) throw new IllegalArgumentException("jwk ausente");
    if (jwk.containsKey("d")) throw new IllegalArgumentException("jwk contém chave privada");
    if (!"EC".equals(jwk.get("kty")) || !crv.equals(jwk.get("crv"))) throw new IllegalArgumentException("jwk não é EC " + crv);
    if (!(jwk.get("x") instanceof String xs) || !(jwk.get("y") instanceof String ys)) throw new IllegalArgumentException("jwk sem x/y");
    byte[] xb = canonicalCoordinate(xs, size);
    byte[] yb = canonicalCoordinate(ys, size);
    BigInteger x = new BigInteger(1, xb);
    BigInteger y = new BigInteger(1, yb);
    BigInteger p = ((ECFieldFp) spec.getCurve().getField()).getP();
    BigInteger a = spec.getCurve().getA();
    BigInteger b = spec.getCurve().getB();
    if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0) throw new IllegalArgumentException("coordenada fora do corpo");
    if (!y.modPow(BigInteger.TWO, p).equals(x.pow(3).add(a.multiply(x)).add(b).mod(p))) {
      throw new IllegalArgumentException("ponto fora da curva");
    }
    try {
      return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), spec));
    } catch (GeneralSecurityException e) {
      throw new IllegalArgumentException("chave inválida", e);
    }
  }

  static byte[] canonicalCoordinate(String s) { return canonicalCoordinate(s, 32); }

  /**
   * Coordenada em base64url canônico: 43 caracteres (P-256) ou 64 (P-384) do alfabeto, sem padding e com os
   * bits finais em zero. Qualquer outra grafia da mesma chave mudaria o jkt (achado do Reversa).
   */
  static byte[] canonicalCoordinate(String s, int size) {
    if (s.length() != (size * 8 + 5) / 6) throw new IllegalArgumentException("coordenada com tamanho errado");
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
      if (!ok) throw new IllegalArgumentException("coordenada fora do alfabeto base64url");
    }
    byte[] b = Base64.getUrlDecoder().decode(s);
    if (b.length != size || !b64(b).equals(s)) throw new IllegalArgumentException("coordenada base64url não canônica");
    return b;
  }

  static byte[] sha256(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(data);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static String b64(byte[] data) { return Base64.getUrlEncoder().withoutPadding().encodeToString(data); }

  private static String escape(String v) { return v.replace("\\", "\\\\").replace("\"", "\\\""); }
}
