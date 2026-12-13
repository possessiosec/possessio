// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.security.PrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Promoção e rebaixamento automáticos no plano de controle (S-0014 variante C, BK-G62, BK-G65, BK-G66). Só
 * promove proposta que aperta e está pronta; assina com a chave do plano de controle e audita. Rebaixa sozinho
 * para a versão anterior num pico de recusas, falso positivo confirmado, release nova ou schema trocado, chama
 * o dono e bloqueia novas promoções da rota por 7 dias. Alargar nunca é automático.
 */
public final class Promoter {
  static final Duration BLOCK = Duration.ofDays(7);
  static final double DEMOTION_MULTIPLE = 3.0;

  /** Sinais da rechecagem diária (BK-G66). */
  public record Signals(double refusalRate, double monitorBaseline, boolean confirmedFalsePositive, boolean newRelease,
      boolean schemaChanged) {}

  private final String kid;
  private final PrivateKey key;
  private final BundleVerifier verifier;
  private final GuardTelemetry audit;
  private final Map<String, Instant> blockedUntil = new ConcurrentHashMap<>();
  private final Map<String, ContractSet> previous = new ConcurrentHashMap<>();

  public Promoter(String kid, PrivateKey controlPlaneKey, BundleVerifier verifier, GuardTelemetry audit) {
    this.kid = kid;
    this.key = controlPlaneKey;
    this.verifier = verifier;
    this.audit = audit;
  }

  private void record(String kind, ContractSet c, String route, String detail) {
    try {
      audit.event(new GuardEvent(kind, c.application, c.release, route, detail, ""));
    } catch (RuntimeException ignored) {
      // auditoria fora do ar não muda a decisão
    }
  }

  /** @return pacote {@code auto_promotion} assinado, ou vazio quando a proposta fica como proposta. */
  public Optional<SignedEnvelope> promote(Proposal p, Readiness.Report readiness, Instant now) {
    ContractSet c = p.current();
    String k = c.application + "@" + c.release + " " + p.route();
    if (p.widens()) { record("proposal_needs_human", c, p.route(), "widening"); return Optional.empty(); }
    Instant until = blockedUntil.get(k);
    if (until != null && now.isBefore(until)) { record("promotion_blocked", c, p.route(), "recent_demotion"); return Optional.empty(); }
    if (!readiness.ready()) { record("promotion_not_ready", c, p.route(), String.join("; ", readiness.reasons())); return Optional.empty(); }
    Policy cur = verifier.current(c.application, c.release);
    if (cur == null || !cur.contracts.digest().equals(c.digest())) { record("proposal_stale", c, p.route(), "contracts changed"); return Optional.empty(); }
    previous.put(k, cur.contracts);
    SignedEnvelope env = GuardBundle.build(verifier.sequence(c.application, c.release) + 1, GuardBundle.Kind.AUTO_PROMOTION,
        p.proposed(), cur.patches).sign(kid, "control_plane", key);
    record("promotion_automatic", c, p.route(), p.proposed().digest());
    return Optional.of(env);
  }

  /** @return pacote {@code auto_demotion} assinado quando um gatilho do BK-G66 dispara; vazio caso contrário. */
  public Optional<SignedEnvelope> dailyRecheck(String application, String release, String route, Signals s, Instant now) {
    String k = application + "@" + release + " " + route;
    ContractSet prev = previous.get(k);
    Policy cur = verifier.current(application, release);
    if (prev == null || cur == null) return Optional.empty();
    boolean spike = s.refusalRate() > DEMOTION_MULTIPLE * Math.max(s.monitorBaseline(), PatchLifecycle.MIN_BASELINE);
    if (!spike && !s.confirmedFalsePositive() && !s.newRelease() && !s.schemaChanged()) return Optional.empty();
    String why = spike ? "refusal_spike" : s.confirmedFalsePositive() ? "false_positive" : s.newRelease() ? "new_release" : "schema_changed";
    SignedEnvelope env = GuardBundle.build(verifier.sequence(application, release) + 1, GuardBundle.Kind.AUTO_DEMOTION,
        prev, cur.patches).sign(kid, "control_plane", key);
    previous.remove(k);
    blockedUntil.put(k, now.plus(BLOCK));
    record("promotion_demoted", cur.contracts, route, why);
    record("page_owner", cur.contracts, route, "route owner");
    return Optional.of(env);
  }
}
