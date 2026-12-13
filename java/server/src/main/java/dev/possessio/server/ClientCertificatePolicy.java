// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.io.ByteArrayInputStream;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXCertPathValidatorResult;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Certificado do aparelho recebido da borda (BK-EX10..EX19), porte do {@code ClientCertPolicy} do Go. O Envoy já
 * validou a cadeia no handshake; o gate confere de novo, com limites próprios, para que um certificado malicioso que
 * passe por uma falha da borda não chegue ao vínculo. Ordem fixa: tamanho antes de qualquer parse (o
 * {@link CertificateFactory} só vê o que passou do teto), forma de cada certificado (algoritmo, extensões, SANs)
 * antes de verificar assinatura, cadeia por último, pela {@link CertPathValidator} PKIX com âncoras só da CA de
 * aparelhos configurada (nunca o cacerts do JDK), revogação desligada e o relógio do gate.
 *
 * <p>Onde o JDK e o {@code crypto/x509} do Go leem diferente, esta classe segue o Go: DER estrito (comprimento
 * mínimo e definido, INTEGER mínimo, BOOLEAN 00/FF, nada depois do certificado), série negativa recusada, curva
 * nomeada P-256/P-384 só, chave RSASSA-PSS recusada, EKU clientAuth conferido na cadeia toda (o PKIX do JDK não
 * confere EKU), âncora conferida na validade e extensões críticas que o Go trata (AKI, SKI, CRLDP, AIA) aceitas.
 */
public final class ClientCertificatePolicy {
  /** Limites do certificado e da cadeia. */
  public record Limits(int maxCertDer, int maxChainDer, int maxDepth, int maxSans, int maxExtensions) {}

  /** 4 KiB por certificado, 16 KiB na cadeia, intermediária e folha abaixo da raiz, 8 SANs, 16 extensões. */
  public static final Limits DEFAULT_LIMITS = new Limits(4096, 16384, 2, 8, 16);

  private static final String CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
  private static final String ANY_EKU = "2.5.29.37.0";
  private static final String SAN = "2.5.29.17";
  // Assinaturas aceitas em qualquer posição: nunca SHA-1, MD5, MD2 nem Ed25519 (BK-EX15). RSASSA-PSS à parte.
  private static final Set<String> SIGNATURES = Set.of(
      "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", // ECDSA SHA-256, SHA-384
      "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12"); // RSA PKCS#1 v1.5 SHA-256, SHA-384
  private static final String RSASSA_PSS = "1.2.840.113549.1.1.10";
  // Extensões que o crypto/x509 do Go trata (parser.go); crítica fora daqui é desconhecida.
  private static final Set<String> HANDLED = Set.of("2.5.29.15", "2.5.29.19", SAN, "2.5.29.30", "2.5.29.31", "2.5.29.35",
      "2.5.29.36", "2.5.29.37", "2.5.29.14", "2.5.29.32", "2.5.29.33", "2.5.29.54", "1.3.6.1.5.5.7.1.1");
  private static final List<ECParameterSpec> CURVES = List.of(curve("secp256r1"), curve("secp384r1"));

  private final Limits limits;
  private final Set<TrustAnchor> anchors;
  private final Clock clock;

  private ClientCertificatePolicy(Limits limits, Set<TrustAnchor> anchors, Clock clock) {
    this.limits = limits;
    this.anchors = Set.copyOf(anchors);
    this.clock = clock;
  }

  /**
   * Lê o PEM da CA de aparelhos (raiz e as intermediárias em sobreposição, BK-A21). Recusa pool vazio, bloco que
   * não seja CERTIFICATE, certificado acima do teto, sem CA:TRUE ou com algoritmo fora da política.
   *
   * @throws IllegalArgumentException configuração recusada
   */
  public static ClientCertificatePolicy fromPem(String pem, Limits l, Clock clock) {
    Objects.requireNonNull(clock, "clock");
    if (l.maxCertDer() <= 0 || l.maxChainDer() <= 0 || l.maxDepth() <= 0 || l.maxSans() <= 0 || l.maxExtensions() <= 0) {
      throw new IllegalArgumentException("limites do certificado precisam ser positivos");
    }
    Set<TrustAnchor> anchors = new LinkedHashSet<>();
    XfccCertificates.pem(pem, (type, der) -> {
      if (!type.equals("CERTIFICATE")) throw new IllegalArgumentException("CA de aparelhos: bloco PEM " + type);
      if (der.length > l.maxCertDer()) throw new IllegalArgumentException("CA de aparelhos: certificado acima do limite");
      X509Certificate c;
      try {
        c = parse(der);
        if (c.getBasicConstraints() < 0) throw new IllegalArgumentException("CA de aparelhos: " + c.getSubjectX500Principal() + " não é CA");
        shape(l, c, true);
      } catch (ClientCertificateException e) {
        throw new IllegalArgumentException("CA de aparelhos: " + e.reason(), e);
      }
      anchors.add(new TrustAnchor(c, null));
    });
    if (anchors.isEmpty()) throw new IllegalArgumentException("CA de aparelhos vazia");
    return new ClientCertificatePolicy(l, anchors, clock);
  }

  public Limits limits() { return limits; }

  /** Só os tamanhos, sem tocar no parser (BK-EX11). {@code chainLens}: intermediárias apresentadas, sem a raiz. */
  public static void preParse(Limits l, int leafLen, int[] chainLens) {
    if (leafLen == 0) throw new ClientCertificateException("cert.MALFORMED");
    if (leafLen > l.maxCertDer()) throw new ClientCertificateException("cert.TOO_LARGE");
    int total = leafLen;
    for (int n : chainLens) {
      if (n > l.maxCertDer()) throw new ClientCertificateException("cert.TOO_LARGE");
      total += n;
      if (total > l.maxChainDer()) throw new ClientCertificateException("cert.CHAIN_TOO_LARGE");
    }
    if (1 + chainLens.length > l.maxDepth()) throw new ClientCertificateException("cert.CHAIN_TOO_DEEP");
  }

  /** Tamanho e forma da folha sem verificar a cadeia: o que vale sem a CA de aparelhos (laboratório, BK-EX13). */
  public static X509Certificate checkShape(Limits l, byte[] der) {
    preParse(l, der.length, new int[0]);
    X509Certificate c = parse(der);
    shape(l, c, false);
    return c;
  }

  /** Verifica a folha e as intermediárias apresentadas (sem a raiz) e devolve a folha verificada. */
  public X509Certificate check(byte[] leafDer, List<byte[]> chainDer) {
    int[] lens = new int[chainDer.size()];
    for (int i = 0; i < lens.length; i++) lens[i] = chainDer.get(i).length;
    preParse(limits, leafDer.length, lens);
    X509Certificate leaf = parse(leafDer);
    shape(limits, leaf, false);
    List<X509Certificate> inter = new ArrayList<>();
    for (byte[] der : chainDer) {
      X509Certificate c = parse(der);
      shape(limits, c, true);
      inter.add(c);
    }
    // Como o Verify do Go: todo caminho da folha pelas intermediárias apresentadas; vale o mais raso.
    List<List<X509Certificate>> paths = new ArrayList<>();
    extend(new ArrayList<>(List.of(leaf)), inter, paths);
    int best = -1;
    for (List<X509Certificate> path : paths) {
      X509Certificate anchor = validate(path);
      if (anchor == null) continue;
      int d = path.size() + (selfSigned(anchor) ? 0 : 1); // âncora intermediária: há uma raiz acima dela
      if (best < 0 || d < best) best = d;
    }
    if (best < 0) throw new ClientCertificateException("cert.UNTRUSTED");
    if (best > limits.maxDepth()) throw new ClientCertificateException("cert.CHAIN_TOO_DEEP");
    return leaf;
  }

  private static void extend(List<X509Certificate> path, List<X509Certificate> pool, List<List<X509Certificate>> out) {
    out.add(List.copyOf(path));
    X509Certificate last = path.get(path.size() - 1);
    for (X509Certificate c : pool) {
      if (path.contains(c) || !Arrays.equals(c.getSubjectX500Principal().getEncoded(), last.getIssuerX500Principal().getEncoded())) continue;
      path.add(c);
      extend(path, pool, out);
      path.remove(path.size() - 1);
    }
  }

  /** PKIX só contra as âncoras configuradas; devolve a âncora usada, ou null. */
  private X509Certificate validate(List<X509Certificate> path) {
    Date now = Date.from(clock.instant());
    try {
      CertPath cp = CertificateFactory.getInstance("X.509").generateCertPath(path);
      PKIXParameters p = new PKIXParameters(anchors);
      p.setRevocationEnabled(false); // como o Go: sem CRL nem OCSP aqui
      p.setDate(now);
      p.setPolicyQualifiersRejected(false); // o Go não recusa qualificadores de política
      p.addCertPathChecker(new GoHandledExtensions());
      PKIXCertPathValidatorResult r = (PKIXCertPathValidatorResult) CertPathValidator.getInstance("PKIX").validate(cp, p);
      X509Certificate anchor = r.getTrustAnchor().getTrustedCert();
      anchor.checkValidity(now); // o PKIX do JDK não olha a validade da âncora; o Go olha
      List<X509Certificate> all = new ArrayList<>(path);
      all.add(anchor);
      for (X509Certificate c : all) {
        List<String> eku = c.getExtendedKeyUsage(); // o PKIX do JDK não confere EKU; o Go pede clientAuth na cadeia
        if (eku != null && !eku.contains(CLIENT_AUTH) && !eku.contains(ANY_EKU)) return null;
      }
      return anchor;
    } catch (CertPathValidatorException | CertificateException e) {
      return null;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("PKIX indisponível", e);
    }
  }

  /** Marca como tratadas as extensões críticas que o Go trata e o PKIX do JDK não (AKI, SKI, CRLDP, AIA). */
  private static final class GoHandledExtensions extends PKIXCertPathChecker {
    @Override public void init(boolean forward) {}

    @Override public boolean isForwardCheckingSupported() { return true; }

    @Override public Set<String> getSupportedExtensions() { return HANDLED; }

    @Override public void check(Certificate cert, Collection<String> unresolved) { unresolved.removeAll(HANDLED); }
  }

  private static boolean selfSigned(X509Certificate c) {
    if (!Arrays.equals(c.getIssuerX500Principal().getEncoded(), c.getSubjectX500Principal().getEncoded())) return false;
    try {
      c.verify(c.getPublicKey());
      return true;
    } catch (GeneralSecurityException | RuntimeException e) {
      return false;
    }
  }

  // ---------------------------------------------------------------------------------------------

  /** Parse que recusa o que o {@code x509.ParseCertificate} do Go recusa e o {@link CertificateFactory} aceitaria. */
  static X509Certificate parse(byte[] der) {
    if (!strictDer(der, 0, der.length, 0)) throw new ClientCertificateException("cert.MALFORMED");
    try {
      X509Certificate c = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
      // o JDK lê um certificado e ignora o resto do fluxo, aceita PEM e converte BER: só o DER exato passa
      if (!Arrays.equals(c.getEncoded(), der)) throw new ClientCertificateException("cert.MALFORMED");
      if (c.getSerialNumber().signum() < 0) throw new ClientCertificateException("cert.MALFORMED"); // Go 1.23+
      c.getSubjectAlternativeNames(); // SAN ilegível: o Go recusa no parse
      c.getExtendedKeyUsage();
      return c;
    } catch (CertificateException | RuntimeException e) {
      if (e instanceof ClientCertificateException ce) throw ce;
      throw new ClientCertificateException("cert.MALFORMED");
    }
  }

  /**
   * DER estrito, como o cryptobyte do Go: um TLV ocupando {@code [off, end)} exato, tag de número baixo, comprimento
   * definido e mínimo, INTEGER mínimo e não vazio, BOOLEAN só 00 ou FF; desce nos construídos.
   */
  private static boolean strictDer(byte[] b, int off, int end, int depth) {
    if (depth > 32) return false;
    while (off < end) {
      int tag = b[off++] & 0xff;
      if ((tag & 0x1f) == 0x1f || off >= end) return false;
      int len = b[off++] & 0xff;
      if (len >= 0x80) {
        int n = len & 0x7f;
        if (n == 0 || n > 4 || off + n > end || b[off] == 0) return false; // indefinido, longo demais ou com zero à esquerda
        long l = 0; // em long: com 4 bytes o comprimento não estoura antes de ser comparado
        for (int i = 0; i < n; i++) l = (l << 8) | (b[off++] & 0xff);
        if (l < 0x80) return false; // forma longa para comprimento curto
        if (l > end - off) return false;
        len = (int) l;
      }
      if (len > end - off) return false;
      if (tag == 0x02 && (len == 0 || len > 1 && (b[off] == 0 && (b[off + 1] & 0x80) == 0 || b[off] == (byte) 0xff && (b[off + 1] & 0x80) != 0))) return false;
      if (tag == 0x01 && (len != 1 || b[off] != 0 && b[off] != (byte) 0xff)) return false;
      if ((tag & 0x20) != 0 && !strictDer(b, off, off + len, depth + 1)) return false;
      off += len;
      if (depth == 0 && off != end) return false; // nada depois do certificado
    }
    return true;
  }

  /** Algoritmo, extensões críticas, número de extensões e de SANs, nessa ordem (a do Go). */
  static void shape(Limits l, X509Certificate c, boolean ca) {
    if (!keyAllowed(c.getPublicKey(), ca) || !signatureAllowed(c)) throw new ClientCertificateException("cert.ALGORITHM");
    Set<String> critical = c.getCriticalExtensionOIDs() == null ? Set.of() : c.getCriticalExtensionOIDs();
    Set<String> other = c.getNonCriticalExtensionOIDs() == null ? Set.of() : c.getNonCriticalExtensionOIDs();
    int sans = sanCount(c);
    for (String oid : critical) {
      // SAN crítica sem nome que o Go lê (só otherName, diretório...) fica sem tratamento no Go
      if (!HANDLED.contains(oid) || oid.equals(SAN) && sans == 0) throw new ClientCertificateException("cert.UNKNOWN_CRITICAL_EXTENSION");
    }
    if (critical.size() + other.size() > l.maxExtensions()) throw new ClientCertificateException("cert.TOO_MANY_EXTENSIONS");
    if (sans > l.maxSans()) throw new ClientCertificateException("cert.TOO_MANY_SANS");
  }

  /** Folha só ECDSA P-256 ou P-384 (chave de hardware do aparelho); CA também RSA de 2048 a 4096 bits. */
  private static boolean keyAllowed(PublicKey k, boolean ca) {
    if (k instanceof ECPublicKey ec) {
      ECParameterSpec p = ec.getParams();
      for (ECParameterSpec want : CURVES) {
        if (want.getCurve().equals(p.getCurve()) && want.getOrder().equals(p.getOrder()) && want.getGenerator().equals(p.getGenerator())
            && want.getCofactor() == p.getCofactor()) return true;
      }
      return false;
    }
    if (k instanceof RSAPublicKey rsa && k.getAlgorithm().equals("RSA")) { // chave RSASSA-PSS: o Go não lê
      int bits = rsa.getModulus().bitLength();
      return ca && bits >= 2048 && bits <= 4096;
    }
    return false;
  }

  private static boolean signatureAllowed(X509Certificate c) {
    String oid = c.getSigAlgOID();
    if (SIGNATURES.contains(oid)) return true;
    if (!oid.equals(RSASSA_PSS) || c.getSigAlgParams() == null) return false;
    // PSS como o Go aceita: SHA-256/384, MGF1 com o mesmo hash, sal do tamanho do hash, trailer 1
    try {
      AlgorithmParameters ap = AlgorithmParameters.getInstance("RSASSA-PSS");
      ap.init(c.getSigAlgParams());
      PSSParameterSpec s = ap.getParameterSpec(PSSParameterSpec.class);
      Map<String, Integer> salt = Map.of("SHA-256", 32, "SHA-384", 48);
      return salt.containsKey(s.getDigestAlgorithm()) && "MGF1".equals(s.getMGFAlgorithm())
          && s.getMGFParameters() instanceof MGF1ParameterSpec m && m.getDigestAlgorithm().equals(s.getDigestAlgorithm())
          && s.getSaltLength() == salt.get(s.getDigestAlgorithm()) && s.getTrailerField() == 1;
    } catch (java.io.IOException | GeneralSecurityException e) {
      return false;
    }
  }

  /** DNS, e-mail, IP e URI somados, como o Go conta. */
  private static int sanCount(X509Certificate c) {
    try {
      Collection<List<?>> names = c.getSubjectAlternativeNames();
      if (names == null) return 0;
      Set<Integer> counted = new HashSet<>(List.of(1, 2, 6, 7));
      int n = 0;
      for (List<?> name : names) if (counted.contains((Integer) name.get(0))) n++;
      return n;
    } catch (CertificateException e) {
      throw new ClientCertificateException("cert.MALFORMED");
    }
  }

  private static ECParameterSpec curve(String name) {
    try {
      AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
      p.init(new ECGenParameterSpec(name));
      return p.getParameterSpec(ECParameterSpec.class);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("curva " + name + " indisponível no JDK", e);
    }
  }
}
