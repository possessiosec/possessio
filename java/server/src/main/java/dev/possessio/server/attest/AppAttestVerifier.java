// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import dev.possessio.server.attest.AttestationException.Reason;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Verificador de App Attest ({@code apple-appattest}) do lado do servidor (BK-B16), na ordem da Apple:
 * cadeia até a raiz configurada, nonce, keyId, rpId, contador, ambiente e id da credencial.
 */
public final class AppAttestVerifier {
  /** Tamanho máximo do objeto de atestação. */
  public static final int MAX_OBJECT_BYTES = 64 * 1024;
  static final String NONCE_OID = "1.2.840.113635.100.8.2";
  private static final byte[] AAGUID_PRODUCTION = Arrays.copyOf("appattest".getBytes(StandardCharsets.US_ASCII), 16);
  private static final byte[] AAGUID_DEVELOPMENT = "appattestdevelop".getBytes(StandardCharsets.US_ASCII);
  private static final Pattern TEAM = Pattern.compile("[A-Z0-9]{10}");
  private static final Pattern BUNDLE = Pattern.compile("[A-Za-z0-9.-]+");

  /**
   * @param teamId o Team ID da Apple (10 caracteres)
   * @param bundleId o bundle id do app
   * @param roots as raízes aceitas: em produção, só a Apple App Attestation Root CA
   * @param allowDevelopment aceita {@code appattestdevelop}; desligado em produção
   */
  public record Config(String teamId, String bundleId, List<X509Certificate> roots, boolean allowDevelopment) {
    public Config {
      if (teamId == null || !TEAM.matcher(teamId).matches()) throw new IllegalArgumentException("teamId inválido");
      if (bundleId == null || !BUNDLE.matcher(bundleId).matches()) throw new IllegalArgumentException("bundleId inválido");
      if (roots == null || roots.isEmpty()) throw new IllegalArgumentException("ao menos uma raiz configurada");
      roots = List.copyOf(roots);
    }
  }

  private final Config config;
  private final Set<TrustAnchor> anchors;
  private final byte[] rpIdHash;

  public AppAttestVerifier(Config config) {
    this.config = config;
    this.anchors = Chains.anchors(config.roots());
    this.rpIdHash = AttestationBinding.sha256((config.teamId() + "." + config.bundleId()).getBytes(StandardCharsets.US_ASCII));
  }

  /**
   * @param attestationObject o objeto devolvido por {@code DCAppAttestService.attestKey}
   * @param keyId o identificador da chave enviado pelo app (base64 padrão, como a Apple devolve)
   * @param clientDataHash o hash recalculado pelo servidor (BK-B15), 32 bytes
   */
  public AppAttestResult verify(byte[] attestationObject, String keyId, byte[] clientDataHash, Instant now) throws AttestationException {
    if (clientDataHash == null || clientDataHash.length != 32) throw new IllegalArgumentException("clientDataHash de 32 bytes");
    if (attestationObject == null || attestationObject.length == 0 || attestationObject.length > MAX_OBJECT_BYTES) throw new AttestationException(Reason.MALFORMED);

    Map<?, ?> top;
    try {
      top = Cbor.decode(attestationObject) instanceof Map<?, ?> m ? m : null;
    } catch (IllegalArgumentException e) {
      throw new AttestationException(Reason.MALFORMED);
    }
    if (top == null || top.size() != 3 || !(top.get("fmt") instanceof String fmt) || !(top.get("attStmt") instanceof Map<?, ?> stmt)
        || !(top.get("authData") instanceof byte[] authData)) {
      throw new AttestationException(Reason.MALFORMED);
    }
    if (!"apple-appattest".equals(fmt)) throw new AttestationException(Reason.FORMAT);
    if (!(stmt.get("x5c") instanceof List<?> x5c) || x5c.size() < 2 || !(stmt.get("receipt") instanceof byte[] receipt)) {
      throw new AttestationException(Reason.MALFORMED);
    }
    List<byte[]> ders = new ArrayList<>();
    for (Object o : x5c) {
      if (!(o instanceof byte[] d)) throw new AttestationException(Reason.MALFORMED);
      ders.add(d);
    }

    // 1. Cadeia até a raiz configurada.
    List<X509Certificate> chain = Chains.parse(ders);
    Chains.verify(chain, config.roots(), anchors, now);
    X509Certificate leaf = chain.get(0);

    // 2. Nonce = SHA-256(authData ‖ clientDataHash) na extensão da folha.
    byte[] nonce = leafNonce(leaf);
    if (!MessageDigest.isEqual(nonce, AttestationBinding.sha256(authData, clientDataHash))) throw new AttestationException(Reason.NONCE);

    // 3 e 4. keyId = SHA-256 da chave pública da folha.
    if (!(leaf.getPublicKey() instanceof ECPublicKey pub) || pub.getParams().getCurve().getField().getFieldSize() != 256) {
      throw new AttestationException(Reason.MALFORMED);
    }
    byte[] point = uncompressedPoint(pub);
    byte[] keyHash = AttestationBinding.sha256(point);
    byte[] sentKeyId;
    try {
      sentKeyId = keyId == null ? null : Base64.getDecoder().decode(keyId);
    } catch (IllegalArgumentException e) {
      sentKeyId = null;
    }
    if (sentKeyId == null || !MessageDigest.isEqual(keyHash, sentKeyId)) throw new AttestationException(Reason.KEY_ID);

    // 5..8. authData: rpIdHash, flags, contador, aaguid, id da credencial e a chave COSE.
    if (authData.length < 37 + 16 + 2) throw new AttestationException(Reason.MALFORMED);
    if (!MessageDigest.isEqual(Arrays.copyOfRange(authData, 0, 32), rpIdHash)) throw new AttestationException(Reason.RP_ID);
    int flags = authData[32] & 0xff;
    // AT (0x40) obrigatória; ED (0x80) só com o mapa de extensões depois da chave COSE.
    if ((flags & 0x40) == 0) throw new AttestationException(Reason.MALFORMED);
    boolean hasExtensions = (flags & 0x80) != 0;
    long counter = ((authData[33] & 0xffL) << 24) | ((authData[34] & 0xff) << 16) | ((authData[35] & 0xff) << 8) | (authData[36] & 0xff);
    if (counter != 0) throw new AttestationException(Reason.COUNTER);
    byte[] aaguid = Arrays.copyOfRange(authData, 37, 53);
    AppAttestResult.Environment env;
    if (Arrays.equals(aaguid, AAGUID_PRODUCTION)) env = AppAttestResult.Environment.PRODUCTION;
    else if (Arrays.equals(aaguid, AAGUID_DEVELOPMENT) && config.allowDevelopment()) env = AppAttestResult.Environment.DEVELOPMENT;
    else throw new AttestationException(Reason.ENVIRONMENT);
    int credLen = ((authData[53] & 0xff) << 8) | (authData[54] & 0xff);
    if (authData.length < 55 + credLen) throw new AttestationException(Reason.MALFORMED);
    byte[] credId = Arrays.copyOfRange(authData, 55, 55 + credLen);
    if (!MessageDigest.isEqual(credId, keyHash)) throw new AttestationException(Reason.KEY_ID);
    Map<?, ?> cose;
    try {
      byte[] rest = Arrays.copyOfRange(authData, 55 + credLen, authData.length);
      int coseLen = Cbor.firstItemLength(rest);
      cose = Cbor.decode(Arrays.copyOf(rest, coseLen)) instanceof Map<?, ?> m ? m : null;
      byte[] extensions = Arrays.copyOfRange(rest, coseLen, rest.length);
      if (hasExtensions != (extensions.length > 0)) throw new AttestationException(Reason.MALFORMED);
      // As extensões (versão do bundle, categoria de validação) não decidem nada; só o formato é conferido.
      if (hasExtensions && !(Cbor.decode(extensions) instanceof Map<?, ?> ext && ext.keySet().stream().allMatch(k -> k instanceof String))) {
        throw new AttestationException(Reason.MALFORMED);
      }
    } catch (IllegalArgumentException e) {
      throw new AttestationException(Reason.MALFORMED);
    }
    if (cose == null || !Long.valueOf(2).equals(cose.get(1L)) || !Long.valueOf(-7).equals(cose.get(3L)) || !Long.valueOf(1).equals(cose.get(-1L))
        || !(cose.get(-2L) instanceof byte[] x) || !(cose.get(-3L) instanceof byte[] y) || x.length != 32 || y.length != 32) {
      throw new AttestationException(Reason.MALFORMED);
    }
    if (!MessageDigest.isEqual(Arrays.copyOfRange(point, 1, 33), x) || !MessageDigest.isEqual(Arrays.copyOfRange(point, 33, 65), y)) {
      throw new AttestationException(Reason.KEY_ID);
    }
    return new AppAttestResult(keyId, pub, env, receipt);
  }

  private static byte[] leafNonce(X509Certificate leaf) throws AttestationException {
    byte[] ext = leaf.getExtensionValue(NONCE_OID);
    if (ext == null) throw new AttestationException(Reason.MALFORMED);
    try {
      Der.Element wrapper = Der.one(ext);
      Der.Element seq = Der.one(wrapper.content());
      if (!wrapper.is(Der.UNIVERSAL, 4) || !seq.is(Der.UNIVERSAL, 16)) throw new IllegalArgumentException();
      for (Der.Element e : seq.children()) {
        if (e.is(Der.CONTEXT, 1) && e.constructed()) {
          Der.Element octets = Der.one(e.content());
          if (octets.is(Der.UNIVERSAL, 4) && octets.content().length == 32) return octets.content();
        }
      }
    } catch (IllegalArgumentException e) {
      throw new AttestationException(Reason.MALFORMED);
    }
    throw new AttestationException(Reason.MALFORMED);
  }

  /** Ponto X9.62 não comprimido (65 bytes) de uma chave P-256. */
  public static byte[] uncompressedPoint(ECPublicKey key) {
    byte[] out = new byte[65];
    out[0] = 4;
    copy32(key.getW().getAffineX(), out, 1);
    copy32(key.getW().getAffineY(), out, 33);
    return out;
  }

  private static void copy32(BigInteger v, byte[] out, int off) {
    byte[] b = v.toByteArray();
    int len = Math.min(b.length, 32);
    System.arraycopy(b, b.length - len, out, off + 32 - len, len);
  }
}
