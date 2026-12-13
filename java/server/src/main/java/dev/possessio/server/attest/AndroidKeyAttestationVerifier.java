// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import dev.possessio.server.attest.AttestationException.Reason;
import java.security.MessageDigest;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Verificador de Android Key Attestation ({@code android-key}) do lado do servidor (BK-B17).
 * Não consulta a lista de revogação do Google: quem implanta confere (ST-216).
 */
public final class AndroidKeyAttestationVerifier {
  static final String KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17";
  private static final int ROOT_OF_TRUST_TAG = 704;

  /**
   * @param roots raízes aceitas: em produção, as raízes de atestação em hardware do Google
   * @param allowSoftware aceita {@code attestationSecurityLevel} Software (só emuladores e testes)
   */
  public record Config(List<X509Certificate> roots, boolean allowSoftware) {
    public Config {
      if (roots == null || roots.isEmpty()) throw new IllegalArgumentException("ao menos uma raiz configurada");
      roots = List.copyOf(roots);
    }
  }

  private final Config config;
  private final Set<TrustAnchor> anchors;

  public AndroidKeyAttestationVerifier(Config config) {
    this.config = config;
    this.anchors = Chains.anchors(config.roots());
  }

  /**
   * @param chain a cadeia devolvida pelo Keystore, folha primeiro
   * @param clientDataHash o hash recalculado pelo servidor (BK-B15), usado como {@code attestationChallenge}
   */
  public AndroidKeyAttestationResult verify(List<byte[]> chain, byte[] clientDataHash, Instant now) throws AttestationException {
    if (clientDataHash == null || clientDataHash.length != 32) throw new IllegalArgumentException("clientDataHash de 32 bytes");
    List<X509Certificate> certs = Chains.parse(chain);
    Chains.verify(certs, config.roots(), anchors, now);
    X509Certificate leaf = certs.get(0);
    byte[] ext = leaf.getExtensionValue(KEY_DESCRIPTION_OID);
    if (ext == null) throw new AttestationException(Reason.MALFORMED);

    int version;
    AndroidKeyAttestationResult.SecurityLevel level;
    byte[] challenge;
    Der.Element softwareEnforced, hardwareEnforced;
    try {
      Der.Element wrapper = Der.one(ext);
      if (!wrapper.is(Der.UNIVERSAL, 4)) throw new IllegalArgumentException();
      Der.Element desc = Der.one(wrapper.content());
      List<Der.Element> f = desc.children();
      if (!desc.is(Der.UNIVERSAL, 16) || f.size() < 8 || !f.get(0).is(Der.UNIVERSAL, 2) || !f.get(1).is(Der.UNIVERSAL, 10)
          || !f.get(4).is(Der.UNIVERSAL, 4) || !f.get(6).is(Der.UNIVERSAL, 16) || !f.get(7).is(Der.UNIVERSAL, 16)) {
        throw new IllegalArgumentException();
      }
      version = Math.toIntExact(f.get(0).integer());
      level = switch ((int) f.get(1).integer()) {
        case 0 -> AndroidKeyAttestationResult.SecurityLevel.SOFTWARE;
        case 1 -> AndroidKeyAttestationResult.SecurityLevel.TRUSTED_ENVIRONMENT;
        case 2 -> AndroidKeyAttestationResult.SecurityLevel.STRONG_BOX;
        default -> throw new IllegalArgumentException();
      };
      challenge = f.get(4).content();
      softwareEnforced = f.get(6);
      hardwareEnforced = f.get(7);
    } catch (IllegalArgumentException | ArithmeticException e) {
      throw new AttestationException(Reason.MALFORMED);
    }
    if (!MessageDigest.isEqual(challenge, clientDataHash)) throw new AttestationException(Reason.NONCE);
    if (level == AndroidKeyAttestationResult.SecurityLevel.SOFTWARE && !config.allowSoftware()) throw new AttestationException(Reason.SECURITY_LEVEL);

    Optional<AndroidKeyAttestationResult.VerifiedBootState> boot = Optional.empty();
    Optional<Boolean> locked = Optional.empty();
    try {
      Der.Element rot = find(hardwareEnforced);
      if (rot == null) rot = find(softwareEnforced);
      if (rot != null) {
        Der.Element seq = Der.one(rot.content());
        List<Der.Element> r = seq.children();
        if (!seq.is(Der.UNIVERSAL, 16) || r.size() < 3 || !r.get(1).is(Der.UNIVERSAL, 1) || !r.get(2).is(Der.UNIVERSAL, 10)) throw new IllegalArgumentException();
        byte[] lockedByte = r.get(1).content();
        if (lockedByte.length != 1) throw new IllegalArgumentException();
        locked = Optional.of(lockedByte[0] != 0);
        AndroidKeyAttestationResult.VerifiedBootState[] states = AndroidKeyAttestationResult.VerifiedBootState.values();
        int s = (int) r.get(2).integer();
        if (s < 0 || s >= states.length) throw new IllegalArgumentException();
        boot = Optional.of(states[s]);
      }
    } catch (IllegalArgumentException e) {
      throw new AttestationException(Reason.MALFORMED);
    }
    return new AndroidKeyAttestationResult(level, leaf.getPublicKey(), version, boot, locked);
  }

  private static Der.Element find(Der.Element authorizationList) {
    for (Der.Element e : authorizationList.children()) if (e.is(Der.CONTEXT, ROOT_OF_TRUST_TAG) && e.constructed()) return e;
    return null;
  }
}
