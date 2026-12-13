// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import dev.possessio.updater.AuditEvent.Action;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Um bundle novo do sync do plano de controle (control-plane-sync §7) passa pelo mesmo canário de uma
 * versão da suíte (S-0012): verificação, publicação para 1, 5, 25, 50 e 100 % dos gates, cada passo
 * conferido pelas métricas dos gates que já aplicaram contra os que não aplicaram (BK-U31, BK-U32).
 *
 * <p>Diferenças em relação ao ciclo de versões: o bundle é dado, não código, e o updater nunca toca em
 * imagem, lock ou binário (BK-R17); o envelope só passa por aqui como texto JSON até 1 MiB. Bundle que
 * muda confiança (CA de aparelho, JWKS) não entra em ciclo automático (BK-U12). E não há rollback por
 * republicação: os gates recusam versão menor (BK-R12), então uma regressão para a expansão, abre
 * incidente e chama um humano para assinar a versão seguinte com a política anterior.
 */
public final class BundleRollout {
  public enum Phase {
    IDLE,
    CANARY,
    HELD
  }

  static final int MAX_ENVELOPE_BYTES = 1 << 20;

  private final String environment;
  private final Version gateVersion;
  private final CanaryPlan plan;
  private final MetricGate metricGate;
  private final Ports.BundleVerifier verifier;
  private final Ports.BundlePublisher publisher;
  private final Ports.Metrics metrics;
  private final Ports.Incidents incidents;
  private final Ports.Audit audit;
  private final Ports.Pager pager;

  private Phase phase = Phase.IDLE;
  private long published;
  private String envelope;
  private Ports.BundleVerdict candidate;
  private int step;
  private Instant stepStartedAt;

  /**
   * @param gateVersion a versão da suíte em execução (entra no incidente)
   * @param published a última versão de bundle já em 100 % dos gates
   */
  public BundleRollout(String environment, Version gateVersion, long published, CanaryPlan plan, Thresholds thresholds,
      Ports.BundleVerifier verifier, Ports.BundlePublisher publisher, Ports.Metrics metrics, Ports.Incidents incidents,
      Ports.Audit audit, Ports.Pager pager) {
    this.environment = Objects.requireNonNull(environment, "environment");
    this.gateVersion = Objects.requireNonNull(gateVersion, "gateVersion");
    this.published = published;
    this.plan = Objects.requireNonNull(plan, "plan");
    this.metricGate = new MetricGate(Objects.requireNonNull(thresholds, "thresholds"));
    this.verifier = Objects.requireNonNull(verifier, "verifier");
    this.publisher = Objects.requireNonNull(publisher, "publisher");
    this.metrics = Objects.requireNonNull(metrics, "metrics");
    this.incidents = Objects.requireNonNull(incidents, "incidents");
    this.audit = Objects.requireNonNull(audit, "audit");
    this.pager = Objects.requireNonNull(pager, "pager");
  }

  public Phase phase() { return phase; }

  /** A versão de bundle em 100 % dos gates. */
  public long published() { return published; }

  private void audit(Instant now, Action a, long version, String detail) {
    audit.record(new AuditEvent(now, environment, a, version > 0 ? "bundle-v" + version : "", detail));
  }

  /** Só JSON de texto: começa com '{', sem bytes de controle fora de espaço em branco. */
  static boolean looksLikeEnvelope(String s) {
    if (s == null || s.isEmpty() || s.getBytes(StandardCharsets.UTF_8).length > MAX_ENVELOPE_BYTES) return false;
    if (s.strip().charAt(0) != '{') return false;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') return false;
      if (c == 0x7f) return false;
    }
    return true;
  }

  /** Um bundle novo chegou do control plane. Com um ciclo em andamento, espera a próxima oferta. */
  public Phase offer(String env, Instant now) {
    if (phase != Phase.IDLE) return phase;
    if (!looksLikeEnvelope(env)) {
      audit(now, Action.BUNDLE_DISCARD, 0, "não é um envelope JSON de bundle até 1 MiB (BK-R17)");
      return phase;
    }
    Ports.BundleVerdict v = verifier.verify(env);
    if (!v.accepted()) {
      audit(now, Action.BUNDLE_DISCARD, v.version(), "recusado: " + v.reason());
      return phase;
    }
    if (v.version() <= published) {
      audit(now, Action.BUNDLE_DISCARD, v.version(), "versão não é maior que a publicada v" + published + " (BK-R12)");
      return phase;
    }
    if (v.changesTrust()) {
      audit(now, Action.REFUSE_AUTOMATIC, v.version(), "muda CA de aparelho ou JWKS; use o runbook de rotação (BK-U12)");
      return phase;
    }
    audit(now, Action.BUNDLE_VERIFY_OK, v.version(), "digest " + v.digest() + (v.loosening() ? ", loosening com segunda assinatura local" : ""));
    envelope = env;
    candidate = v;
    step = 0;
    startStep(now);
    phase = Phase.CANARY;
    return phase;
  }

  private void startStep(Instant now) {
    int percent = plan.steps().get(step).percent();
    publisher.publish(envelope, candidate.version(), percent);
    stepStartedAt = now;
    audit(now, Action.BUNDLE_STEP, candidate.version(), percent + " % dos gates");
  }

  /** Avança o canário quando o passo cumpriu o tempo mínimo e as métricas passam. */
  public Phase tick(Instant now) {
    if (phase != Phase.CANARY) return phase;
    CanaryPlan.Step s = plan.steps().get(step);
    if (Duration.between(stepStartedAt, now).compareTo(s.minDuration()) < 0) return phase;
    MetricGate.Verdict v = metricGate.evaluate(metrics.window(Ports.Stack.BLUE, stepStartedAt, now),
        metrics.window(Ports.Stack.GREEN, stepStartedAt, now));
    switch (v.outcome()) {
      case INSUFFICIENT -> {
        return phase;
      }
      case FAIL -> {
        halt(now, s.percent(), v.reasons());
        return phase;
      }
      case PASS -> {}
    }
    if (step + 1 < plan.steps().size()) {
      step++;
      startStep(now);
      return phase;
    }
    published = candidate.version();
    audit(now, Action.BUNDLE_PROMOTE, published, "100 % dos gates");
    reset();
    return phase;
  }

  private void halt(Instant now, int percent, List<String> reasons) {
    long v = candidate.version();
    publisher.hold(v);
    String reason = "bundle v" + v + " regrediu em " + percent + " % dos gates";
    incidents.open(new Incident(now, environment, gateVersion, "bundle-canary", reason, reasons));
    audit(now, Action.BUNDLE_HALT, v, reason + ": " + String.join("; ", reasons));
    pager.page(environment, reason + "; os gates que aplicaram não voltam ao v" + published
        + " (recusam versão menor, BK-R12): assine um v" + (v + 1) + " com a política anterior e ofereça de novo");
    phase = Phase.HELD;
  }

  /** Um humano publicou a correção (ou decidiu manter); o updater volta a aceitar ofertas. */
  public void acknowledgeHold(long nowPublished, Instant now) {
    if (phase != Phase.HELD) throw new IllegalStateException("rollout de bundle não está parado");
    published = nowPublished;
    audit(now, Action.APPROVED, nowPublished, "parada do bundle resolvida por um humano");
    reset();
  }

  private void reset() {
    phase = Phase.IDLE;
    envelope = null;
    candidate = null;
    step = 0;
    stepStartedAt = null;
  }
}
