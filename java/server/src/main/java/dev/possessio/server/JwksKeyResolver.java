// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Chaves de assinatura do IdP por {@code kid}, a partir do JWKS (BK-S7).
 *
 * <ul>
 *   <li>O conjunto pode ter várias chaves; cada busca bem-sucedida substitui o conjunto inteiro.
 *   <li>Um {@code kid} desconhecido dispara nova busca, no máximo uma por {@code minRefetchInterval}.
 *   <li>O conjunto é buscado de novo a cada {@code refreshInterval} (padrão 5 min), então uma chave
 *       retirada pelo IdP deixa de verificar nesse prazo, sem depender de chegar um kid novo.
 *   <li>Busca com falha mantém as chaves conhecidas e é repetida no máximo uma vez por
 *       {@code minRefetchInterval}; sem busca bem-sucedida há mais de {@code maxStaleness}
 *       (padrão 1 h), nada é aceito (falha fechada).
 *   <li>{@link #invalidate()} força a busca na próxima chamada (aviso de rotação do IdP).
 * </ul>
 *
 * Nunca há aceitação sem chave.
 */
public final class JwksKeyResolver {
  /** Intervalo padrão de recarga periódica. */
  public static final Duration DEFAULT_REFRESH_INTERVAL = Duration.ofMinutes(5);

  /** Idade máxima padrão do conjunto sem busca bem-sucedida. */
  public static final Duration DEFAULT_MAX_STALENESS = Duration.ofHours(1);

  private record Entry(String family, PublicKey key) {}

  private final JwksSource source;
  private final long minRefetchMillis;
  private final long refreshMillis;
  private final long maxStalenessMillis;
  private final Clock clock;
  private Map<String, Entry> keys = Map.of();
  private long loadedAt = Long.MIN_VALUE;
  private long lastFailedAttempt = Long.MIN_VALUE;
  private long lastUnknownRefetch = Long.MIN_VALUE;
  private boolean invalidated;

  public JwksKeyResolver(JwksSource source, Duration minRefetchInterval, Clock clock) {
    this(source, minRefetchInterval, DEFAULT_REFRESH_INTERVAL, DEFAULT_MAX_STALENESS, clock);
  }

  /** @param refreshInterval recarga periódica do conjunto */
  public JwksKeyResolver(JwksSource source, Duration minRefetchInterval, Duration refreshInterval, Clock clock) {
    this(source, minRefetchInterval, refreshInterval, DEFAULT_MAX_STALENESS, clock);
  }

  public JwksKeyResolver(JwksSource source, Duration minRefetchInterval, Duration refreshInterval,
      Duration maxStaleness, Clock clock) {
    if (refreshInterval.compareTo(maxStaleness) > 0) throw new IllegalArgumentException("refreshInterval maior que maxStaleness");
    this.source = source;
    this.minRefetchMillis = minRefetchInterval.toMillis();
    this.refreshMillis = refreshInterval.toMillis();
    this.maxStalenessMillis = maxStaleness.toMillis();
    this.clock = clock;
  }

  /** Força a busca do JWKS na próxima chamada, por exemplo ao receber aviso de rotação do IdP. */
  public synchronized void invalidate() { invalidated = true; }

  /**
   * {@code true} se houve busca bem-sucedida dentro de {@code maxStaleness}. Separa "JWKS fora do ar"
   * (503 no gate, BK-X5) de "kid desconhecido" (401); não dispara busca.
   */
  public synchronized boolean available() {
    return loadedAt != Long.MIN_VALUE && clock.millis() - loadedAt <= maxStalenessMillis;
  }

  /** @param alg RS256 ou ES256 (o algoritmo do header do token) */
  public synchronized PublicKey resolve(String kid, String alg) throws UnknownKeyException {
    String family = family(alg);
    long now = clock.millis();
    boolean neverLoaded = loadedAt == Long.MIN_VALUE;
    boolean due = neverLoaded || invalidated || now - loadedAt >= refreshMillis;
    if (due && (invalidated || elapsed(lastFailedAttempt, now))) refresh(now);
    Entry e = keys.get(kid);
    if (e == null && elapsed(lastUnknownRefetch, now)) {
      lastUnknownRefetch = now;
      refresh(now);
      e = keys.get(kid);
    }
    if (loadedAt == Long.MIN_VALUE || now - loadedAt > maxStalenessMillis) throw new UnknownKeyException(kid);
    if (e == null || !e.family().equals(family)) throw new UnknownKeyException(kid);
    return e.key();
  }

  private boolean elapsed(long since, long now) {
    return since == Long.MIN_VALUE || now - since >= minRefetchMillis;
  }

  private void refresh(long now) {
    invalidated = false;
    try {
      keys = parse(source.fetch());
      loadedAt = now;
      lastFailedAttempt = Long.MIN_VALUE;
    } catch (IOException | RuntimeException e) {
      lastFailedAttempt = now;
      // mantém as chaves conhecidas até maxStaleness; nova tentativa depois de minRefetchInterval
    }
  }

  private static String family(String alg) {
    if ("RS256".equals(alg)) return "RSA";
    if ("ES256".equals(alg)) return "EC";
    return "?";
  }

  static Map<String, Entry> parse(String json) {
    Map<String, Entry> out = new HashMap<>();
    Object keys = Json.parseObject(json).get("keys");
    if (!(keys instanceof List<?> list)) throw new IllegalArgumentException("JWKS sem keys");
    for (Object o : list) {
      if (!(o instanceof Map<?, ?> k) || !(k.get("kid") instanceof String kid)) continue;
      if (k.get("use") != null && !"sig".equals(k.get("use"))) continue;
      try {
        if ("RSA".equals(k.get("kty"))) {
          if (k.get("alg") != null && !"RS256".equals(k.get("alg"))) continue;
          BigInteger n = new BigInteger(1, Base64.getUrlDecoder().decode((String) k.get("n")));
          BigInteger e = new BigInteger(1, Base64.getUrlDecoder().decode((String) k.get("e")));
          if (n.bitLength() < 2048) continue;
          RSAPublicKey pk = (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
          out.put(kid, new Entry("RSA", pk));
        } else if ("EC".equals(k.get("kty"))) {
          out.put(kid, new Entry("EC", Jwk.p256PublicKey(k)));
        }
      } catch (GeneralSecurityException | RuntimeException ex) {
        // chave malformada é ignorada; as outras continuam
      }
    }
    return Map.copyOf(out);
  }
}
