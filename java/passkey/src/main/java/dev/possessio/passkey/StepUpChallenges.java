// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * BK-W4: desafios WebAuthn presos ao {@code jkt} da sessão e, no step-up, ao hash da operação
 * (BK-W9). A entrega segue o modelo formal {@code formal/PossessioFormal/Suite/Passkey.lean}
 * ({@code deliver}): já usado → {@link Outcome#REPLAYED}; asserção recusada pelo verificador →
 * {@link Outcome#BAD_ASSERTION} sem consumir; depois disso o desafio é consumido e só então
 * chave, operação e verificação do usuário são conferidas.
 *
 * <p>A verificação WebAuthn (assinatura, origem, rpId, contador) é do chamador, pelo
 * {@link WebAuthnVerifier}, que recebe os bytes do desafio guardado, nunca os do cliente.
 */
public final class StepUpChallenges {
  /** Validade máxima de um desafio. */
  public static final Duration MAX_TTL = Duration.ofMinutes(5);
  /** Validade padrão. */
  public static final Duration DEFAULT_TTL = Duration.ofMinutes(2);

  /** Resultado da entrega de uma asserção. */
  public enum Outcome {
    OK, UNKNOWN, EXPIRED, REPLAYED, BAD_ASSERTION, JKT_MISMATCH, OPERATION_MISMATCH, NO_USER_VERIFICATION;

    public boolean ok() { return this == OK; }
  }

  /** O que o verificador WebAuthn concluiu: asserção válida para o desafio e flag {@code UV}. */
  public record WebAuthnResult(boolean valid, boolean userVerified) {}

  /** Verificador WebAuthn do chamador (IdP ou biblioteca dedicada). */
  @FunctionalInterface
  public interface WebAuthnVerifier {
    WebAuthnResult verify(byte[] storedChallenge);
  }

  /** Desafio emitido: vai para o cliente em {@code challenge} (base64url) e serve de id. */
  public record Issued(String challenge, Purpose purpose, Instant expiresAt) {
    @Override public String toString() { return "Issued[purpose=" + purpose + ", expiresAt=" + expiresAt + "]"; }
  }

  private final ChallengeStore store;
  private final Clock clock;
  private final Duration ttl;
  private final SecureRandom random = new SecureRandom();

  public StepUpChallenges(ChallengeStore store, Clock clock) { this(store, clock, DEFAULT_TTL); }

  public StepUpChallenges(ChallengeStore store, Clock clock, Duration ttl) {
    this.store = Objects.requireNonNull(store, "store");
    this.clock = Objects.requireNonNull(clock, "clock");
    if (ttl.isZero() || ttl.isNegative() || ttl.compareTo(MAX_TTL) > 0) throw new IllegalArgumentException("validade fora de (0, 5 min]");
    this.ttl = ttl;
  }

  /**
   * @param jkt {@code jkt} do proof DPoP validado na requisição que pediu o desafio
   * @param opHash hash da operação ({@link OperationHash}), obrigatório no step-up e proibido nos outros
   */
  public Issued issue(Purpose purpose, String jkt, String opHash) {
    Objects.requireNonNull(purpose, "purpose");
    if (!Text.isThumbprint(jkt)) throw new IllegalArgumentException("jkt fora do formato");
    if ((purpose == Purpose.STEP_UP) != (opHash != null)) throw new IllegalArgumentException("hash da operação só e sempre no step-up");
    byte[] bytes = new byte[32];
    random.nextBytes(bytes);
    String id = Text.B64U.encodeToString(bytes);
    Instant expiresAt = clock.instant().plus(ttl);
    store.put(new StoredChallenge(id, bytes, purpose, jkt, opHash, expiresAt, false));
    return new Issued(id, purpose, expiresAt);
  }

  /**
   * @param challenge desafio que o cliente devolveu (o mesmo de {@link Issued#challenge()})
   * @param proofJkt {@code jkt} do proof DPoP validado que acompanha a asserção, ou {@code null}
   * @param opHash hash da operação que o servidor vai executar agora (BK-W9), ou {@code null} fora do step-up
   */
  public Outcome deliver(String challenge, String proofJkt, String opHash, WebAuthnVerifier verifier) {
    Optional<StoredChallenge> found = store.get(challenge);
    if (found.isEmpty()) return Outcome.UNKNOWN;
    StoredChallenge c = found.get();
    if (c.used()) return Outcome.REPLAYED;
    if (!clock.instant().isBefore(c.expiresAt())) {
      store.remove(c.id());
      return Outcome.EXPIRED;
    }
    WebAuthnResult r;
    try {
      r = verifier.verify(c.challenge());
    } catch (RuntimeException e) {
      r = null;
    }
    if (r == null || !r.valid()) return Outcome.BAD_ASSERTION;
    if (!store.consume(c.id())) return Outcome.REPLAYED;
    if (!Text.constantTimeEquals(c.jkt(), proofJkt)) return Outcome.JKT_MISMATCH;
    if (!Objects.equals(c.opHash(), opHash)) return Outcome.OPERATION_MISMATCH;
    if (c.purpose() == Purpose.STEP_UP && !r.userVerified()) return Outcome.NO_USER_VERIFICATION;
    return Outcome.OK;
  }
}
