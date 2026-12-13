// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Nonce sem estado: {@code <kid>.<janela>.<HMAC>}. Vale a janela atual e a anterior. O mesmo valor
 * serve a todos os clientes durante a janela; nada é gravado.
 *
 * <p>Rotação da chave HMAC sem derrubar quem tem nonce em mãos: publique a chave nova em primeiro
 * lugar e mantenha a anterior na lista por pelo menos duas janelas; depois retire a anterior.
 */
public final class StatelessNonceService implements NonceVerifier {
  private final NonceKey current;
  private final Map<String, SecretKeySpec> keys = new LinkedHashMap<>();
  private final long windowSeconds;
  private final Clock clock;

  /**
   * @param keys a primeira emite; todas validam. Kids distintos.
   */
  public StatelessNonceService(List<NonceKey> keys, Duration window, Clock clock) {
    if (keys == null || keys.isEmpty()) throw new IllegalArgumentException("pelo menos uma chave");
    if (window.getSeconds() < 1) throw new IllegalArgumentException("janela inválida");
    HashSet<String> kids = new HashSet<>();
    for (NonceKey k : keys) {
      if (!kids.add(k.kid())) throw new IllegalArgumentException("kid repetido: " + k.kid());
      this.keys.put(k.kid(), new SecretKeySpec(k.secret(), "HmacSHA256"));
    }
    this.current = keys.get(0);
    this.windowSeconds = window.getSeconds();
    this.clock = clock;
  }

  /** Uma chave só, com kid {@code k0}. */
  public StatelessNonceService(byte[] secret, Duration window, Clock clock) {
    this(List.of(new NonceKey("k0", secret)), window, clock);
  }

  /** Nonce da janela atual, com a chave atual, para o cabeçalho {@code DPoP-Nonce}. */
  public String current() { return forWindow(current.kid(), window()); }

  /** kid da chave que emite. */
  public String currentKid() { return current.kid(); }

  @Override
  public boolean isValid(String nonce) {
    if (nonce == null || nonce.length() > 64) return false;
    String[] parts = nonce.split("\\.", -1);
    if (parts.length != 3 || !keys.containsKey(parts[0])) return false;
    long w;
    try {
      w = Long.parseLong(parts[1], 36);
    } catch (NumberFormatException e) {
      return false;
    }
    long now = window();
    if (w != now && w != now - 1) return false;
    return MessageDigest.isEqual(nonce.getBytes(StandardCharsets.US_ASCII),
        forWindow(parts[0], w).getBytes(StandardCharsets.US_ASCII));
  }

  private long window() { return Math.floorDiv(clock.instant().getEpochSecond(), windowSeconds); }

  private String forWindow(String kid, long w) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(keys.get(kid));
      byte[] tag = mac.doFinal(("dpop-nonce:" + kid + ":" + w).getBytes(StandardCharsets.US_ASCII));
      return kid + "." + Long.toString(w, 36) + "." + Jwk.b64(tag).substring(0, 22);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }
}
