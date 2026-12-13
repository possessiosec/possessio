// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import dev.possessio.server.Jwk;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Piso local (control-plane-sync §6): raízes fixadas, segundos signatários, teto da janela de
 * tolerância e tolerância de relógio. Fica na configuração do gate, nunca no bundle; a organização vem
 * do certificado do gate.
 */
public final class Floor {
  public static final Duration DEFAULT_MAX_GRACE = Duration.ofDays(7);
  public static final Duration MAX_MAX_GRACE = Duration.ofDays(30);

  final String org;
  final Duration maxGrace;
  final Duration skew;
  final Map<String, ECPublicKey> roots;
  final Map<String, ECPublicKey> second;

  private Floor(String org, Duration maxGrace, Duration skew, Map<String, ECPublicKey> roots, Map<String, ECPublicKey> second) {
    this.org = org;
    this.maxGrace = maxGrace;
    this.skew = skew;
    this.roots = roots;
    this.second = second;
  }

  public String org() { return org; }

  public Duration maxGrace() { return maxGrace; }

  public int rootCount() { return roots.size(); }

  public int secondSignerCount() { return second.size(); }

  private static Map<String, ECPublicKey> keys(Object v) {
    Map<String, ECPublicKey> out = new LinkedHashMap<>();
    if (v == null) return out;
    if (!(v instanceof List<?> l)) throw new IllegalArgumentException("lista de chaves inválida");
    for (Object e : l) {
      if (!(e instanceof Map<?, ?> m) || !Schema.only(m, Set.of("kty", "crv", "x", "y", "kid")))
        throw new IllegalArgumentException("chave do piso inválida");
      Map<String, Object> pub = Map.of("kty", String.valueOf(m.get("kty")), "crv", String.valueOf(m.get("crv")),
          "x", String.valueOf(m.get("x")), "y", String.valueOf(m.get("y")));
      ECPublicKey k = Jwk.p256PublicKey(pub);
      out.put(Jwk.thumbprint(pub), k);
    }
    return out;
  }

  /** Lê {@code {"roots","secondSigners","maxGraceSeconds","skewSeconds"}}. */
  public static Floor fromJson(Map<String, Object> m, String org) {
    if (!Schema.only(m, Set.of("roots", "secondSigners", "maxGraceSeconds", "skewSeconds", "underAttackLoosening")) || org == null || !Schema.ORG.matcher(org).matches())
      throw new IllegalArgumentException("piso local inválido");
    Map<String, ECPublicKey> roots = keys(m.get("roots"));
    if (roots.isEmpty()) throw new IllegalArgumentException("piso sem raiz fixada");
    Map<String, ECPublicKey> second = keys(m.get("secondSigners"));
    for (String k : second.keySet())
      if (roots.containsKey(k)) throw new IllegalArgumentException("a mesma chave é raiz e segundo signatário");
    Duration grace = DEFAULT_MAX_GRACE;
    if (m.containsKey("maxGraceSeconds")) {
      if (!(m.get("maxGraceSeconds") instanceof Long n) || n < 1 || Duration.ofSeconds(n).compareTo(MAX_MAX_GRACE) > 0)
        throw new IllegalArgumentException("maxGraceSeconds entre 1 s e 30 dias");
      grace = Duration.ofSeconds(n);
    }
    Duration skew = Duration.ofSeconds(300);
    if (m.containsKey("skewSeconds")) {
      if (!(m.get("skewSeconds") instanceof Long n) || n < 0 || n > 3600) throw new IllegalArgumentException("skewSeconds entre 0 e 3600");
      skew = Duration.ofSeconds(n);
    }
    // Afrouxar pede sempre as duas assinaturas, também em paranoia (decisão do mantenedor em 2026-12-07, que substitui
    // a de 2026-11-30). "two" continua aceito por compatibilidade; "one" pede a exceção que não existe mais e o piso é
    // recusado, em vez de ignorado em silêncio.
    if (m.containsKey("underAttackLoosening") && !"two".equals(m.get("underAttackLoosening")))
      throw new IllegalArgumentException("underAttackLoosening só aceita two: afrouxar pede sempre a segunda assinatura");
    return new Floor(org, grace, skew, roots, second);
  }
}
