// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * BK-B14: desafios de atestação de 32 bytes, de uso único, por sessão ({@code jkt}) e com validade curta.
 * Em memória, para um processo; em cluster, use um armazenamento compartilhado com remoção atômica.
 */
public final class AttestationChallenges {
  /** Validade máxima permitida pela spec. */
  public static final Duration MAX_TTL = Duration.ofMinutes(5);
  private static final int DEFAULT_MAX_OUTSTANDING = 100_000;

  private record Entry(String jkt, Instant expires) {}

  private final Map<String, Entry> outstanding = new ConcurrentHashMap<>();
  private final Clock clock;
  private final Duration ttl;
  private final int maxOutstanding;
  private final Supplier<String> generator;

  public AttestationChallenges(Clock clock, Duration ttl) { this(clock, ttl, DEFAULT_MAX_OUTSTANDING); }

  public AttestationChallenges(Clock clock, Duration ttl, int maxOutstanding) {
    this(clock, ttl, maxOutstanding, randomGenerator(new SecureRandom()));
  }

  /** Gerador trocável só para testes do pacote. */
  AttestationChallenges(Clock clock, Duration ttl, int maxOutstanding, Supplier<String> generator) {
    if (ttl.isZero() || ttl.isNegative() || ttl.compareTo(MAX_TTL) > 0) throw new IllegalArgumentException("validade entre 0 e 5 minutos");
    if (maxOutstanding < 1) throw new IllegalArgumentException("maxOutstanding >= 1");
    this.clock = clock;
    this.ttl = ttl;
    this.maxOutstanding = maxOutstanding;
    this.generator = generator;
  }

  private static Supplier<String> randomGenerator(SecureRandom random) {
    return () -> {
      byte[] b = new byte[32];
      random.nextBytes(b);
      return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    };
  }

  /** Emite um desafio para a sessão {@code jkt}. */
  public String issue(String jkt) {
    if (!AttestationBinding.isB64u(jkt)) throw new IllegalArgumentException("jkt deve ser base64url");
    Instant now = clock.instant();
    if (outstanding.size() >= maxOutstanding) outstanding.values().removeIf(e -> !now.isBefore(e.expires()));
    if (outstanding.size() >= maxOutstanding) throw new IllegalStateException("desafios pendentes demais");
    String challenge = generator.get();
    outstanding.put(challenge, new Entry(jkt, now.plus(ttl)));
    return challenge;
  }

  /** Consome o desafio: some na primeira tentativa, válida ou não. */
  public void consume(String challenge, String jkt) throws AttestationException {
    Entry e = challenge == null ? null : outstanding.remove(challenge);
    if (e == null || !clock.instant().isBefore(e.expires()) || jkt == null
        || !MessageDigest.isEqual(e.jkt().getBytes(java.nio.charset.StandardCharsets.US_ASCII), jkt.getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
      throw new AttestationException(AttestationException.Reason.CHALLENGE);
    }
  }
}
