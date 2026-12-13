// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.assertion;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Chaves de asserção do gate e o JWKS publicado no listener interno (BK-X12). A chave nova é publicada
 * antes do uso ({@code publishLead}, para os verificadores recarregarem o JWKS) e a anterior continua
 * publicada por {@code retireAfter} (≥ vida da asserção + tolerância) depois da troca.
 */
public final class AssertionKeyRing {
  /** Tempo mínimo entre publicar e ativar: a recarga periódica padrão do JWKS no verificador. */
  public static final Duration DEFAULT_PUBLISH_LEAD = Duration.ofMinutes(5);

  /** Tempo que a chave anterior continua publicada: bem acima de 30 s de vida + tolerância. */
  public static final Duration DEFAULT_RETIRE_AFTER = Duration.ofMinutes(10);

  private record Published(AssertionKey key, Instant publishedAt, Instant retireAt) {}

  private final Clock clock;
  private final Duration publishLead;
  private final Duration retireAfter;
  private final Map<String, Published> keys = new LinkedHashMap<>();
  private AssertionKey active;

  public AssertionKeyRing(AssertionKey initial, Clock clock) {
    this(initial, clock, DEFAULT_PUBLISH_LEAD, DEFAULT_RETIRE_AFTER);
  }

  public AssertionKeyRing(AssertionKey initial, Clock clock, Duration publishLead, Duration retireAfter) {
    this.clock = Objects.requireNonNull(clock);
    this.publishLead = publishLead;
    this.retireAfter = retireAfter;
    this.active = Objects.requireNonNull(initial);
    keys.put(initial.kid(), new Published(initial, Instant.MIN, null));
  }

  public synchronized AssertionKey active() { return active; }

  /** Publica uma chave nova no JWKS sem usá-la ainda. */
  public synchronized void publish(AssertionKey next) {
    if (keys.containsKey(next.kid())) throw new IllegalStateException("kid já publicado: " + next.kid());
    keys.put(next.kid(), new Published(next, clock.instant(), null));
  }

  /** Passa a assinar com a chave publicada {@code kid}; a anterior sai do JWKS depois de {@code retireAfter}. */
  public synchronized void activate(String kid) {
    Published p = keys.get(kid);
    if (p == null) throw new IllegalStateException("chave não publicada: " + kid);
    Instant now = clock.instant();
    if (p.publishedAt().plus(publishLead).isAfter(now)) throw new IllegalStateException("chave publicada há menos de " + publishLead);
    if (p.key() == active) return;
    Published old = keys.get(active.kid());
    keys.put(active.kid(), new Published(old.key(), old.publishedAt(), now.plus(retireAfter)));
    keys.put(kid, new Published(p.key(), p.publishedAt(), null));
    active = p.key();
  }

  /** JWKS público ({@code {"keys":[...]}}) com as chaves publicadas e ainda não retiradas. */
  public synchronized String jwks() {
    Instant now = clock.instant();
    keys.values().removeIf(p -> p.retireAt() != null && !now.isBefore(p.retireAt()));
    List<String> out = new ArrayList<>();
    for (Published p : keys.values()) {
      var w = p.key().publicKey().getW();
      out.add("{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"" + p.key().kid() + "\",\"use\":\"sig\",\"alg\":\"ES256\",\"x\":\""
          + coord(w.getAffineX()) + "\",\"y\":\"" + coord(w.getAffineY()) + "\"}");
    }
    return "{\"keys\":[" + String.join(",", out) + "]}";
  }

  private static String coord(BigInteger v) {
    byte[] raw = v.toByteArray();
    byte[] out = new byte[32];
    int n = Math.min(raw.length, 32);
    System.arraycopy(raw, raw.length - n, out, 32 - n, n);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(out);
  }
}
