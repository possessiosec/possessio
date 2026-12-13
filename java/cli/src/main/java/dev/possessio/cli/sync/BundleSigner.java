// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import dev.possessio.server.Json;
import dev.possessio.server.Jwk;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Monta e assina bundles (control-plane-sync §4): payload canônico, JWS na serialização JSON geral,
 * assinatura {@code control} (raiz ou chave delegada) e assinatura {@code local} acrescentada pela
 * segunda parte sobre os mesmos bytes. A chave privada fica só na memória deste processo.
 */
public final class BundleSigner {
  private BundleSigner() {}

  /** Uma chave de assinatura P-256 lida de um JWK com {@code d}. */
  public record Key(ECPrivateKey priv, Map<String, Object> pub, String kid) {
    public static Key fromJwk(Map<String, Object> jwk) {
      if (!(jwk.get("d") instanceof String d)) throw new IllegalArgumentException("o JWK da chave de assinatura precisa de d");
      Map<String, Object> pub = new LinkedHashMap<>();
      pub.put("crv", jwk.get("crv"));
      pub.put("kty", jwk.get("kty"));
      pub.put("x", jwk.get("x"));
      pub.put("y", jwk.get("y"));
      Jwk.p256PublicKey(pub);
      try {
        AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
        ap.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
        byte[] db = Schema.b64Strict(d);
        if (db.length != 32) throw new IllegalArgumentException("d precisa de 32 bytes");
        ECPrivateKey priv = (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(new BigInteger(1, db), spec));
        return new Key(priv, Map.copyOf(pub), Jwk.thumbprint(pub));
      } catch (GeneralSecurityException | Schema.SchemaException e) {
        throw new IllegalArgumentException("chave de assinatura inválida", e);
      }
    }
  }

  static String b64(String s) { return Schema.b64(s.getBytes(StandardCharsets.UTF_8)); }

  static String sign(ECPrivateKey k, String input) {
    try {
      Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
      s.initSign(k);
      s.update(input.getBytes(StandardCharsets.US_ASCII));
      return Schema.b64(s.sign());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Delegação da raiz para a chave do control plane (§4.3), válida em [nbf, exp). */
  public static String delegation(Key root, Map<String, Object> keyPub, String org, long nbf, long exp) {
    Map<String, Object> pub = new LinkedHashMap<>();
    for (String k : List.of("crv", "kty", "x", "y")) pub.put(k, keyPub.get(k));
    Jwk.p256PublicKey(pub);
    if (!Schema.ORG.matcher(org).matches() || nbf >= exp) throw new IllegalArgumentException("delegação inválida");
    String h = b64(Canonical.write(Map.of("alg", "ES256", "kid", root.kid(), "typ", "possessio-cp-dlg+jwt")));
    String p = b64(Canonical.write(Map.of("exp", exp, "jwk", pub, "nbf", nbf, "org", org)));
    return h + "." + p + "." + sign(root.priv(), h + "." + p);
  }

  static Map<String, String> signature(Key k, String role, String dlg, String payloadB64) {
    Map<String, Object> h = new LinkedHashMap<>();
    h.put("alg", "ES256");
    h.put("jwk", k.pub());
    h.put("kid", k.kid());
    h.put("role", role);
    h.put("typ", "possessio-cp+jws");
    if (dlg != null) h.put("dlg", dlg);
    String ph = b64(Canonical.write(h));
    Map<String, String> s = new LinkedHashMap<>();
    s.put("protected", ph);
    s.put("signature", sign(k.priv(), ph + "." + payloadB64));
    return s;
  }

  /** Assina o payload (já validado pelo chamador) com a chave do control plane e, opcional, a local. */
  public static String sign(Map<String, Object> payload, Key control, String dlg, Key local) {
    String p = b64(Canonical.write(payload));
    List<Object> sigs = new ArrayList<>();
    sigs.add(signature(control, "control", dlg, p));
    if (local != null) sigs.add(signature(local, "local", null, p));
    return envelope(p, sigs);
  }

  /** Acrescenta a segunda assinatura local a um envelope existente, sem tocar no payload. */
  public static String cosign(String envelope, Key local) {
    Map<String, Object> env = Json.parseObject(envelope);
    if (env.size() != 2 || !(env.get("payload") instanceof String p) || !(env.get("signatures") instanceof List<?> l) || l.size() >= 4)
      throw new IllegalArgumentException("envelope de bundle inválido");
    List<Object> sigs = new ArrayList<>(l);
    for (Object o : l) {
      Verifier.Sig s = Verifier.signature(o);
      if (s == null) throw new IllegalArgumentException("assinatura existente inválida");
      if (s.kid().equals(local.kid())) throw new IllegalArgumentException("esta chave já assinou o bundle");
    }
    sigs.add(signature(local, "local", null, p));
    return envelope(p, sigs);
  }

  private static String envelope(String payloadB64, List<Object> sigs) {
    StringBuilder sb = new StringBuilder("{\"payload\":");
    Canonical.quote(sb, payloadB64);
    sb.append(",\"signatures\":[");
    for (int i = 0; i < sigs.size(); i++) {
      if (i > 0) sb.append(',');
      @SuppressWarnings("unchecked") Map<String, Object> s = (Map<String, Object>) sigs.get(i);
      sb.append("{\"protected\":");
      Canonical.quote(sb, (String) s.get("protected"));
      sb.append(",\"signature\":");
      Canonical.quote(sb, (String) s.get("signature"));
      sb.append('}');
    }
    return sb.append("]}").toString();
  }

  /**
   * Confere o payload contra o esquema antes de assinar: a CLI nunca assina o que o gate recusaria
   * por esquema, e recusa desligar o anti-downgrade (BK-R14).
   */
  public static void check(Map<String, Object> payload) {
    if (Schema.unknownMembers(payload)) throw new IllegalArgumentException("membro desconhecido no bundle (BK-R17)");
    try {
      Verifier.Bundle b = Verifier.Bundle.parse(payload);
      if (!b.policy.antiDowngrade()) throw new IllegalArgumentException("antiDowngrade precisa ser true (BK-R14)");
      Canonical.write(payload);
    } catch (Schema.SchemaException e) {
      throw new IllegalArgumentException("bundle fora do esquema do control-plane-sync §4.2");
    }
  }
}
