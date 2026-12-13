// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import dev.possessio.updater.AuditEvent.Action;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * O ciclo da atualização contínua (S-0012), como máquina de estados acionada por {@link
 * #tick(Instant)}. Cada chamada olha o relógio, consulta as portas e dá no máximo um passo; quem
 * chama decide a cadência (um timer de um minuto basta).
 *
 * <pre>
 * IDLE ──ciclo──▶ verifica ─▶ verde ─▶ pré-tráfego ─▶ CANARY 1 → 5 → 25 → 50 → 100 %
 *                    │            │                       │  ▲
 *                 descarta     descarta          freio ──▶ AWAITING_APPROVAL
 *                                                         │
 *                                       métrica pior ─▶ rollback + incidente
 *                                                         ▼
 *                                   OBSERVING (24 a 72 h) ─▶ IDLE, ou rollback para N-1
 *                                                         └─ sem alvo bom ─▶ HELD + pager
 * </pre>
 */
public final class Updater {
  public enum Phase {
    IDLE,
    CANARY,
    AWAITING_APPROVAL,
    OBSERVING,
    HELD
  }

  /** As portas que o updater usa. */
  public record Wiring(
      Ports.Channel channel,
      Ports.ReleaseVerifier verifier,
      Ports.Rollout rollout,
      Ports.PreTrafficChecks checks,
      Ports.Metrics metrics,
      Ports.Approvals approvals,
      Ports.Incidents incidents,
      Ports.Audit audit,
      Ports.Pager pager) {
    public Wiring {
      Objects.requireNonNull(channel, "channel");
      Objects.requireNonNull(verifier, "verifier");
      Objects.requireNonNull(rollout, "rollout");
      Objects.requireNonNull(checks, "checks");
      Objects.requireNonNull(metrics, "metrics");
      Objects.requireNonNull(approvals, "approvals");
      Objects.requireNonNull(incidents, "incidents");
      Objects.requireNonNull(audit, "audit");
      Objects.requireNonNull(pager, "pager");
    }
  }

  private final UpdaterConfig cfg;
  private final Wiring io;
  private final CandidateGate candidateGate;
  private final MetricGate metricGate;
  private final GoodVersions good;
  private final Map<Version, Integer> failures = new HashMap<>();
  private final Set<Version> bad = new HashSet<>();

  private Lock running;
  private Phase phase = Phase.IDLE;
  private Instant nextCycleAt;
  private long lastIndexVersion;
  private int incidentFreeCycles;

  private Release candidate;
  private int step;
  private Instant stepStartedAt;
  private Instant observeSince;
  private MetricWindow baseline;
  private boolean holdAudited;

  public Updater(UpdaterConfig cfg, Lock running, Instant firstCycleAt, Wiring io) {
    this.cfg = Objects.requireNonNull(cfg, "cfg");
    this.running = Objects.requireNonNull(running, "running");
    this.nextCycleAt = Objects.requireNonNull(firstCycleAt, "firstCycleAt");
    this.io = Objects.requireNonNull(io, "io");
    this.candidateGate = new CandidateGate(io.verifier(), cfg.expectedSigner());
    this.metricGate = new MetricGate(cfg.thresholds());
    this.good = new GoodVersions(running);
  }

  public Phase tick(Instant now) {
    switch (phase) {
      case IDLE -> idle(now);
      case CANARY -> canary(now);
      case AWAITING_APPROVAL -> awaiting(now);
      case OBSERVING -> observing(now);
      case HELD -> {}
    }
    return phase;
  }

  /**
   * Aviso de CVE publicada depois do release (BK-U42). Crítica tira a versão da lista de boas na
   * hora; se for o candidato em andamento, ele volta.
   */
  public void onAdvisory(Version v, Cve cve, Instant now) {
    if (!cve.critical()) return;
    good.revoke(v);
    bad.add(v);
    audit(now, Action.CRITICAL_CVE, v, cve.id());
    if (candidate != null && candidate.version().equals(v)) {
      String reason = "CVE crítica " + cve.id() + " publicada durante o ciclo";
      if (phase == Phase.OBSERVING) rollbackPromoted(now, reason, List.of(cve.id()));
      else failCanary(now, reason, List.of(cve.id()));
    } else if (running.version().equals(v)) {
      page(now, "versão em execução " + v + " com CVE crítica " + cve.id() + " e nenhum ciclo em andamento");
    }
  }

  /** Um humano resolveu a parada; o updater volta a esperar o próximo ciclo. */
  public void acknowledgeHold(Lock nowRunning, Instant now) {
    if (phase != Phase.HELD) throw new IllegalStateException("updater não está parado");
    running = Objects.requireNonNull(nowRunning, "nowRunning");
    phase = Phase.IDLE;
    nextCycleAt = now.plus(cfg.interval());
  }

  public Phase phase() {
    return phase;
  }

  public Lock running() {
    return running;
  }

  public List<Version> goodVersions() {
    return good.versions();
  }

  public Set<Version> badVersions() {
    return Set.copyOf(bad);
  }

  public Instant nextCycleAt() {
    return nextCycleAt;
  }

  public int incidentFreeCycles() {
    return incidentFreeCycles;
  }

  // ---- IDLE: busca, verificação e pré-tráfego

  private void idle(Instant now) {
    if (now.isBefore(nextCycleAt)) return;
    if (cfg.frozenAt(now)) {
      nextCycleAt = freezeEnd(now);
      audit(now, Action.FREEZE_SKIP, null, "ciclo adiado até " + nextCycleAt);
      return;
    }
    nextCycleAt = now.plus(cfg.interval());
    audit(now, Action.FETCH, null, "");
    Optional<Release> fetched = io.channel().latestStable();
    if (fetched.isEmpty()) {
      audit(now, Action.NO_RELEASE, null, "canal sem release estável");
      return;
    }
    Release r = fetched.get();
    Admission a =
        candidateGate.admit(r, running, good.previous(running.version()), lastIndexVersion, bad, now);
    switch (a) {
      case Admission.UpToDate u -> {
        lastIndexVersion = Math.max(lastIndexVersion, r.indexVersion());
        audit(now, Action.UP_TO_DATE, u.running(), "");
      }
      case Admission.Discarded d -> audit(now, Action.DISCARD, r.version(), d.reason());
      case Admission.Refused f -> {
        lastIndexVersion = Math.max(lastIndexVersion, r.indexVersion());
        audit(now, Action.REFUSE_AUTOMATIC, r.version(), f.reason());
      }
      case Admission.Admitted ok -> start(ok.release(), now);
    }
  }

  private void start(Release r, Instant now) {
    lastIndexVersion = Math.max(lastIndexVersion, r.indexVersion());
    audit(now, Action.VERIFY_OK, r.version(), "");
    io.rollout().deployGreen(r.lock());
    audit(now, Action.GREEN_DEPLOYED, r.version(), "");
    for (Precheck c : Precheck.values()) {
      Ports.CheckResult res = c.run(io.checks(), r.lock());
      if (!res.ok()) {
        io.rollout().discardGreen();
        audit(now, Action.PRECHECK_FAILED, r.version(), c.label + ": " + res.detail());
        recordFailure(r.version(), now);
        return;
      }
    }
    candidate = r;
    baseline = null;
    enterStep(0, now);
  }

  private enum Precheck {
    CONTRACT("contrato"),
    DOCTOR("doctor --probe"),
    SMOKE("aparelho sintético");

    final String label;

    Precheck(String label) {
      this.label = label;
    }

    Ports.CheckResult run(Ports.PreTrafficChecks c, Lock l) {
      return switch (this) {
        case CONTRACT -> c.contract(l);
        case DOCTOR -> c.doctorProbe(l);
        case SMOKE -> c.syntheticDeviceSmoke(l);
      };
    }
  }

  // ---- CANARY e AWAITING_APPROVAL

  private void enterStep(int i, Instant now) {
    step = i;
    int p = percent();
    if (cfg.brake().needsApproval(p, incidentFreeCycles)
        && !io.approvals().approved(cfg.environment(), candidate.version(), p)) {
      if (phase != Phase.AWAITING_APPROVAL)
        audit(now, Action.AWAIT_APPROVAL, candidate.version(), "aguardando aprovação para " + p + " %");
      phase = Phase.AWAITING_APPROVAL;
      return;
    }
    if (phase == Phase.AWAITING_APPROVAL) audit(now, Action.APPROVED, candidate.version(), p + " %");
    io.rollout().setGreenWeight(p);
    stepStartedAt = now;
    holdAudited = false;
    phase = Phase.CANARY;
    audit(now, Action.STEP, candidate.version(), p + " %");
  }

  private void canary(Instant now) {
    if (freezeRollback(now)) return;
    MetricGate.Verdict v = stepVerdict(now);
    if (v.outcome() == MetricGate.Outcome.FAIL) {
      failCanary(now, "métrica pior que o azul em " + percent() + " %", v.reasons());
      return;
    }
    if (cfg.frozenAt(now)) {
      holdAt(now);
      return;
    }
    Duration min = cfg.plan().steps().get(step).minDuration();
    if (v.outcome() != MetricGate.Outcome.PASS || now.isBefore(stepStartedAt.plus(min))) return;
    if (step == cfg.plan().steps().size() - 1) promote(now);
    else enterStep(step + 1, now);
  }

  private void awaiting(Instant now) {
    if (freezeRollback(now)) return;
    if (stepStartedAt != null) {
      // O verde ainda recebe o peso do passo anterior: o portão de métricas continua valendo.
      MetricGate.Verdict v = stepVerdict(now);
      if (v.outcome() == MetricGate.Outcome.FAIL) {
        failCanary(now, "métrica pior que o azul aguardando aprovação", v.reasons());
        return;
      }
    }
    if (cfg.frozenAt(now)) {
      holdAt(now);
      return;
    }
    enterStep(step, now);
  }

  private MetricGate.Verdict stepVerdict(Instant now) {
    List<MetricWindow> blueSamples = io.metrics().window(Ports.Stack.BLUE, stepStartedAt, now);
    List<MetricWindow> greenSamples = io.metrics().window(Ports.Stack.GREEN, stepStartedAt, now);
    Optional<MetricWindow> green = MetricGate.trusted(greenSamples);
    Optional<MetricWindow> blue = MetricGate.trusted(blueSamples);
    if (green.isEmpty() || (blue.isEmpty() && baseline == null))
      return metricGate.evaluate(blueSamples, greenSamples);
    if (blue.isPresent() && blue.get().requests() >= cfg.thresholds().minRequests())
      baseline = blue.get();
    // Do passo em que o azul fica sem tráfego (100 %) em diante, a referência é a última janela
    // do azul com amostra suficiente.
    MetricWindow ref = baseline != null ? baseline : blue.get();
    return metricGate.evaluate(ref, green.get());
  }

  private boolean freezeRollback(Instant now) {
    if (!cfg.frozenAt(now) || cfg.onFreeze() != Freeze.InProgress.ROLLBACK) return false;
    io.rollout().discardGreen();
    audit(now, Action.FREEZE_ROLLBACK, candidate.version(), "congelamento começou em " + percent() + " %");
    endCycle();
    nextCycleAt = later(nextCycleAt, freezeEnd(now));
    return true;
  }

  private void holdAt(Instant now) {
    if (holdAudited) return;
    holdAudited = true;
    audit(now, Action.HOLD, candidate.version(), "congelamento: parado em " + currentWeight() + " %");
  }

  private int currentWeight() {
    if (phase == Phase.AWAITING_APPROVAL) return step == 0 ? 0 : cfg.plan().steps().get(step - 1).percent();
    return percent();
  }

  private void failCanary(Instant now, String reason, List<String> evidence) {
    io.rollout().discardGreen();
    Version v = candidate.version();
    String where = phase == Phase.AWAITING_APPROVAL ? "aprovação de " + percent() + " %" : "canário " + percent() + " %";
    io.incidents().open(new Incident(now, cfg.environment(), v, where, reason, evidence));
    audit(now, Action.ROLLBACK, v, where + ": " + reason + " " + evidence);
    incidentFreeCycles = 0;
    recordFailure(v, now);
    endCycle();
  }

  // ---- PROMOÇÃO e OBSERVAÇÃO

  private void promote(Instant now) {
    io.rollout().promote();
    good.add(candidate.lock());
    running = candidate.lock();
    observeSince = now;
    phase = Phase.OBSERVING;
    audit(now, Action.PROMOTE, running.version(), "azul parado e mantido; observação de " + cfg.observation());
  }

  private void observing(Instant now) {
    List<MetricWindow> green = io.metrics().window(Ports.Stack.GREEN, observeSince, now);
    MetricGate.Verdict v = metricGate.evaluate(List.of(baseline), green);
    if (v.outcome() == MetricGate.Outcome.FAIL) {
      rollbackPromoted(now, "regressão na observação", v.reasons());
      return;
    }
    if (now.isBefore(observeSince.plus(cfg.observation()))) return;
    incidentFreeCycles++;
    audit(now, Action.OBSERVED_OK, running.version(), "ciclos sem incidente: " + incidentFreeCycles);
    endCycle();
  }

  private void rollbackPromoted(Instant now, String reason, List<String> evidence) {
    Version v = candidate.version();
    good.remove(v);
    io.incidents().open(new Incident(now, cfg.environment(), v, "observação", reason, evidence));
    incidentFreeCycles = 0;
    recordFailure(v, now);
    Optional<Lock> target = good.rollbackTarget(v);
    endCycle();
    if (target.isEmpty()) {
      phase = Phase.HELD;
      audit(now, Action.HOLD, v, "nenhuma versão boa para rollback (BK-U42)");
      page(now, "rollback de " + v + " sem alvo bom: N, N-1 e N-2 indisponíveis ou com CVE crítica");
      return;
    }
    io.rollout().rollbackTo(target.get());
    running = target.get();
    audit(now, Action.ROLLBACK, v, "observação: " + reason + " " + evidence + "; de volta a " + running.version());
  }

  // ---- utilidades

  private void recordFailure(Version v, Instant now) {
    int n = failures.merge(v, 1, Integer::sum);
    if (n >= cfg.badAfterFailures() && bad.add(v))
      audit(now, Action.MARK_BAD, v, n + " falhas; versão ruim para a organização (BK-U43)");
  }

  private void endCycle() {
    candidate = null;
    stepStartedAt = null;
    observeSince = null;
    baseline = null;
    holdAudited = false;
    phase = Phase.IDLE;
  }

  private int percent() {
    return cfg.plan().steps().get(step).percent();
  }

  private Instant freezeEnd(Instant now) {
    Instant end = now;
    boolean moved = true;
    while (moved) {
      moved = false;
      for (Freeze f : cfg.freezes())
        if (f.covers(end)) {
          end = f.end();
          moved = true;
        }
    }
    return end;
  }

  private static Instant later(Instant a, Instant b) {
    return a.isAfter(b) ? a : b;
  }

  private void page(Instant now, String reason) {
    io.pager().page(cfg.environment(), reason);
    audit(now, Action.PAGE, null, reason);
  }

  private void audit(Instant now, Action action, Version v, String detail) {
    io.audit().record(new AuditEvent(now, cfg.environment(), action, v == null ? "" : v.toString(), detail));
  }
}
