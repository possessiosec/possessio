// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static dev.possessio.updater.Fixtures.KEYS;
import static dev.possessio.updater.Fixtures.SIGNER;
import static dev.possessio.updater.Fixtures.T0;
import static dev.possessio.updater.Fixtures.lock;
import static dev.possessio.updater.Fixtures.release;
import static dev.possessio.updater.Fixtures.sha;
import static dev.possessio.updater.Fixtures.window;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.updater.AuditEvent.Action;
import dev.possessio.updater.Updater.Phase;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

class UpdaterTest {
  final Fixtures.World world = new Fixtures.World();
  UpdaterConfig cfg = ConfigTest.defaults();
  Updater updater;

  Updater updater() {
    if (updater == null) updater = new Updater(cfg, lock("1.4.0"), T0, world.wiring());
    return updater;
  }

  /** Avança o relógio em passos de 10 min de {@code from} até {@code to}. */
  Instant run(Instant from, Duration span) {
    Instant t = from;
    Instant end = from.plus(span);
    while (!t.isAfter(end)) {
      updater().tick(t);
      t = t.plus(Duration.ofMinutes(10));
    }
    return end;
  }

  static Version v(String s) {
    return Version.parse(s);
  }

  List<Integer> weights() {
    return world.rollout.stream().filter(s -> s.startsWith("weight ")).map(s -> Integer.parseInt(s.substring(7))).toList();
  }

  // Critério 3, parte 1 (BK-U33): por padrão produção vai a 100 % sem aprovação.
  @Test
  void productionPromotesToHundredWithoutApprovalByDefault() {
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(8));
    assertEquals(Phase.OBSERVING, updater().phase());
    assertEquals(List.of(1, 5, 25, 50, 100), weights());
    assertEquals("promote", world.rollout.get(world.rollout.size() - 1));
    run(T0.plus(Duration.ofHours(8)), Duration.ofHours(50));
    assertEquals(Phase.IDLE, updater().phase());
    assertEquals(v("1.5.0"), updater().running().version());
    assertEquals(List.of(v("1.5.0"), v("1.4.0")), updater().goodVersions());
    assertEquals(1, updater().incidentFreeCycles());
    assertEquals(T0.plus(Duration.ofDays(7)), updater().nextCycleAt());
    assertTrue(world.incidents.isEmpty());
    assertFalse(world.actions().contains(Action.AWAIT_APPROVAL));
    // BK-U44: cada decisão auditada, em ordem.
    List<Action> a = world.actions();
    assertEquals(List.of(Action.FETCH, Action.VERIFY_OK, Action.GREEN_DEPLOYED, Action.STEP), a.subList(0, 4));
    assertEquals(5, a.stream().filter(x -> x == Action.STEP).count());
    assertTrue(a.indexOf(Action.PROMOTE) < a.indexOf(Action.OBSERVED_OK));
  }

  @Test
  void stepsRespectMinimumDurations() {
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofMinutes(50));
    assertEquals(List.of(1, 5), weights());
    run(T0.plus(Duration.ofMinutes(60)), Duration.ofMinutes(50));
    assertEquals(List.of(1, 5, 25), weights());
    run(T0.plus(Duration.ofMinutes(120)), Duration.ofMinutes(50));
    assertEquals(List.of(1, 5, 25), weights()); // 25 % desde 60 min: fica 2 h
    updater().tick(T0.plus(Duration.ofMinutes(180)));
    assertEquals(List.of(1, 5, 25, 50), weights());
  }

  // Critério 3, parte 2: com freio, espera no passo escolhido.
  @Test
  void brakeWaitsAtChosenStep() {
    cfg = cfg.withBrake(Brake.at(25));
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(3));
    assertEquals(Phase.AWAITING_APPROVAL, updater().phase());
    assertEquals(List.of(1, 5), weights());
    assertEquals(5, world.greenWeight);
    world.approve = true;
    updater().tick(T0.plus(Duration.ofHours(3)).plusSeconds(1));
    assertEquals(Phase.CANARY, updater().phase());
    assertEquals(25, world.greenWeight);
    assertTrue(world.actions().contains(Action.APPROVED));
  }

  @Test
  void brakeLiftsAfterIncidentFreeCycles() {
    cfg = cfg.withBrake(Brake.at(25, 1));
    world.approve = true;
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(60));
    assertEquals(1, updater().incidentFreeCycles());
    world.approve = false;
    world.next = Optional.of(release("1.6.0", 12));
    run(T0.plus(Duration.ofDays(7)), Duration.ofHours(8));
    assertEquals(Phase.OBSERVING, updater().phase());
    assertEquals(v("1.6.0"), updater().running().version());
  }

  // Critério 2 (BK-U31, BK-U43): 5xx pior em 5 % volta sozinho e abre incidente.
  @Test
  void fiveHundredsAtFivePercentRollBackWithIncident() {
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofMinutes(40));
    assertEquals(5, world.greenWeight);
    world.green = window(1000, 0.05);
    updater().tick(T0.plus(Duration.ofMinutes(50)));
    assertEquals(Phase.IDLE, updater().phase());
    assertEquals("discard", world.rollout.get(world.rollout.size() - 1));
    assertEquals(0, world.greenWeight);
    assertEquals(1, world.incidents.size());
    Incident i = world.incidents.get(0);
    assertEquals(v("1.5.0"), i.candidate());
    assertEquals("canário 5 %", i.phase());
    assertTrue(i.evidence().get(0).startsWith("5xx"), i.evidence().toString());
    assertEquals(v("1.4.0"), updater().running().version());
    assertTrue(world.actions().contains(Action.ROLLBACK));
  }

  // Critério 1 (BK-U11): candidato ruim descartado, pilha em execução intocada.
  @Test
  void badCandidateLeavesRunningStackUntouched() {
    world.next = Optional.of(release("1.5.0", 11));
    world.report = new VerificationReport(false, SIGNER, true, 3, sha('f'), List.of());
    run(T0, Duration.ofHours(1));
    assertEquals(Phase.IDLE, updater().phase());
    assertTrue(world.rollout.isEmpty());
    assertTrue(world.actions().contains(Action.DISCARD));
    assertEquals(T0.plus(Duration.ofDays(7)), updater().nextCycleAt());
  }

  // Critério 6 (BK-U12): mudança de CA não entra no ciclo automático.
  @Test
  void trustChangeIsRefusedWithoutTouchingTheStack() {
    Trust other = new Trust(Set.of("ca:devices-2"), Fixtures.TRUST.pins(), Fixtures.TRUST.trustRoots());
    world.next = Optional.of(new Release(lock("1.5.0", other, KEYS, Set.of()), Migration.none(), 11, T0.plus(Duration.ofDays(30))));
    run(T0, Duration.ofHours(1));
    assertTrue(world.rollout.isEmpty());
    assertTrue(world.actions().contains(Action.REFUSE_AUTOMATIC));
  }

  // BK-U21: contrato, doctor e aparelho sintético antes de qualquer tráfego.
  @Test
  void preTrafficFailureDiscardsBeforeAnyTraffic() {
    world.next = Optional.of(release("1.5.0", 11));
    world.smoke = Ports.CheckResult.fail("aparelho sintético não obteve token");
    updater().tick(T0);
    assertEquals(List.of("deploy 1.5.0", "discard"), world.rollout);
    assertTrue(weights().isEmpty());
    assertTrue(world.actions().contains(Action.PRECHECK_FAILED));
  }

  // BK-U40: regressão na observação volta para N-1.
  @Test
  void regressionDuringObservationRollsBackToPrevious() {
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(8));
    assertEquals(Phase.OBSERVING, updater().phase());
    world.green = window(Fixtures.window(1000, 0.001).source(), true, 1000, 0.001, 120, Set.of("TimeoutException"));
    updater().tick(T0.plus(Duration.ofHours(20)));
    assertEquals(Phase.IDLE, updater().phase());
    assertEquals("rollback 1.4.0", world.rollout.get(world.rollout.size() - 1));
    assertEquals(v("1.4.0"), updater().running().version());
    assertFalse(updater().goodVersions().contains(v("1.5.0")));
    assertEquals("observação", world.incidents.get(0).phase());
  }

  // Critério 4 (BK-U42): rollback para versão com CVE crítica nova é recusado.
  @Test
  void rollbackToVersionWithNewCriticalCveIsRefused() {
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(8));
    updater().onAdvisory(v("1.4.0"), new Cve("CVE-2026-0003", Severity.CRITICAL), T0.plus(Duration.ofHours(9)));
    world.green = window(1000, 0.05);
    updater().tick(T0.plus(Duration.ofHours(10)));
    assertEquals(Phase.HELD, updater().phase());
    assertTrue(world.rollout.stream().noneMatch(s -> s.startsWith("rollback")));
    assertEquals(1, world.pages.size());
    assertTrue(world.actions().contains(Action.HOLD));
    // Parado espera um humano: nenhum ciclo novo começa sozinho.
    world.next = Optional.of(release("1.6.0", 12));
    run(T0.plus(Duration.ofDays(7)), Duration.ofHours(1));
    assertEquals(Phase.HELD, updater().phase());
  }

  @Test
  void criticalCveOnCandidateDuringCanaryRollsBack() {
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(1));
    updater().onAdvisory(v("1.5.0"), new Cve("CVE-2026-0004", Severity.CRITICAL), T0.plus(Duration.ofMinutes(61)));
    assertEquals(Phase.IDLE, updater().phase());
    assertTrue(updater().badVersions().contains(v("1.5.0")));
    assertEquals(1, world.incidents.size());
  }

  // BK-U32: o canário não aceita métrica só da carga em teste.
  @Test
  void workloadOnlyMetricsRollBack() {
    world.next = Optional.of(release("1.5.0", 11));
    world.green = window(MetricWindow.Source.WORKLOAD, true, 1000, 0.0, 100, Set.of());
    run(T0, Duration.ofMinutes(10));
    assertEquals(Phase.IDLE, updater().phase());
    assertTrue(world.incidents.get(0).evidence().get(0).contains("BK-U32"));
  }

  // BK-U43: falha repetida marca a versão como ruim; o próximo ciclo a descarta.
  @Test
  void repeatedFailureMarksVersionBad() {
    world.next = Optional.of(release("1.5.0", 11));
    world.green = window(1000, 0.05);
    run(T0, Duration.ofMinutes(10));
    run(T0.plus(Duration.ofDays(7)), Duration.ofMinutes(10));
    assertTrue(updater().badVersions().contains(v("1.5.0")));
    world.rollout.clear();
    run(T0.plus(Duration.ofDays(14)), Duration.ofMinutes(10));
    assertTrue(world.rollout.isEmpty());
    assertEquals(Action.DISCARD, world.audit.get(world.audit.size() - 1).action());
  }

  // BK-U34: congelamento adia o ciclo.
  @Test
  void freezePostponesCycle() {
    Instant end = T0.plus(Duration.ofDays(3));
    cfg = cfg.withFreezes(List.of(new Freeze(T0.minus(Duration.ofDays(1)), end, "fechamento do mês")), Freeze.InProgress.ROLLBACK);
    world.next = Optional.of(release("1.5.0", 11));
    updater().tick(T0);
    assertTrue(world.rollout.isEmpty());
    assertEquals(end, updater().nextCycleAt());
    updater().tick(end);
    assertEquals(Phase.CANARY, updater().phase());
  }

  @Test
  void freezeDuringCanaryRollsBackByDefault() {
    Instant start = T0.plus(Duration.ofHours(1));
    cfg = cfg.withFreezes(List.of(new Freeze(start, start.plus(Duration.ofDays(1)), "pico")), Freeze.InProgress.ROLLBACK);
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(2));
    assertEquals(Phase.IDLE, updater().phase());
    assertEquals("discard", world.rollout.get(world.rollout.size() - 1));
    assertTrue(world.incidents.isEmpty()); // congelamento não é falha da versão
    assertTrue(world.actions().contains(Action.FREEZE_ROLLBACK));
  }

  @Test
  void freezeDuringCanaryCanHoldAtCurrentStep() {
    Instant start = T0.plus(Duration.ofMinutes(45));
    Instant end = start.plus(Duration.ofHours(6));
    cfg = cfg.withFreezes(List.of(new Freeze(start, end, "pico")), Freeze.InProgress.HOLD);
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(6));
    assertEquals(Phase.CANARY, updater().phase());
    assertEquals(List.of(1, 5), weights());
    assertEquals(1, world.actions().stream().filter(a -> a == Action.HOLD).count());
    run(end, Duration.ofHours(1));
    assertEquals(List.of(1, 5, 25), weights());
  }

  @Test
  void upToDateDoesNothing() {
    world.next = Optional.of(release("1.4.0", 11));
    updater().tick(T0);
    assertTrue(world.rollout.isEmpty());
    assertEquals(Action.UP_TO_DATE, world.audit.get(world.audit.size() - 1).action());
  }

  // BK-L44: depois de aceitar o índice 11, um índice 10 é revertido.
  @Test
  void rolledBackIndexAfterCycleIsDiscarded() {
    world.next = Optional.of(release("1.5.0", 11));
    run(T0, Duration.ofHours(60));
    world.next = Optional.of(release("1.6.0", 10));
    world.rollout.clear();
    updater().tick(T0.plus(Duration.ofDays(7)));
    assertTrue(world.rollout.isEmpty());
    assertTrue(world.audit.get(world.audit.size() - 1).detail().contains("revertido"));
  }
}
