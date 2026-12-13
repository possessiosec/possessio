// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Locks, releases e portas falsas para os testes. Só dados de exemplo. */
final class Fixtures {
  private Fixtures() {}

  static final String SIGNER = "https://ci.example.com/possessio/release@refs/tags";
  static final Instant T0 = Instant.parse("2026-01-05T03:00:00Z");
  static final Trust TRUST = new Trust(Set.of("ca:devices-1"), Set.of("pin:a", "pin:b"), Set.of("root:1"));
  static final Set<String> KEYS = Set.of("kms:example/assertion-signing", "kms:example/nonce-hmac");

  static String sha(char c) {
    return "sha256:" + String.valueOf(c).repeat(64);
  }

  static Lock lock(String version) {
    return lock(version, TRUST, KEYS, Set.of("replay.jti", "registry.device"));
  }

  static Lock lock(String version, Trust trust, Set<String> keys, Set<String> schema) {
    char d = (char) ('a' + Math.abs(version.hashCode()) % 6);
    Map<String, Component> c = new HashMap<>();
    c.put("possessio-gate", new Component("possessio-gate", version, sha(d), SIGNER, sha('f')));
    c.put("possessio-enroll", new Component("possessio-enroll", version, sha('e'), SIGNER, sha('f')));
    return new Lock(Version.parse(version), c, trust, keys, schema);
  }

  static Release release(String version, long index) {
    return new Release(lock(version), Migration.none(), index, T0.plusSeconds(86400L * 365));
  }

  static VerificationReport goodReport() {
    return new VerificationReport(true, SIGNER, true, 3, sha('f'), List.of());
  }

  static MetricWindow window(long requests, double r5xx) {
    return window(MetricWindow.Source.GATE, true, requests, r5xx, 120, Set.of());
  }

  static MetricWindow window(
      MetricWindow.Source src, boolean auth, long requests, double r5xx, double p99, Set<String> errors) {
    return new MetricWindow(src, auth, requests, 0.02, r5xx, Map.of("dpop", 0.001), p99, 0.99, errors);
  }

  /** Todas as portas num objeto só, com o que cada uma recebeu. */
  static final class World
      implements Ports.Channel,
          Ports.ReleaseVerifier,
          Ports.Rollout,
          Ports.PreTrafficChecks,
          Ports.Metrics,
          Ports.Approvals,
          Ports.Incidents,
          Ports.Audit,
          Ports.Pager {
    Optional<Release> next = Optional.empty();
    VerificationReport report = goodReport();
    Ports.CheckResult contract = Ports.CheckResult.pass();
    Ports.CheckResult doctor = Ports.CheckResult.pass();
    Ports.CheckResult smoke = Ports.CheckResult.pass();
    MetricWindow blue = Fixtures.window(1000, 0.001);
    MetricWindow green = Fixtures.window(1000, 0.001);
    boolean approve;

    final List<String> rollout = new ArrayList<>();
    final List<Incident> incidents = new ArrayList<>();
    final List<AuditEvent> audit = new ArrayList<>();
    final List<String> pages = new ArrayList<>();
    int greenWeight;

    Updater.Wiring wiring() {
      return new Updater.Wiring(this, this, this, this, this, this, this, this, this);
    }

    List<AuditEvent.Action> actions() {
      return audit.stream().map(AuditEvent::action).toList();
    }

    @Override
    public Optional<Release> latestStable() {
      return next;
    }

    @Override
    public VerificationReport verify(Component component) {
      return report;
    }

    @Override
    public void deployGreen(Lock lock) {
      rollout.add("deploy " + lock.version());
    }

    @Override
    public void setGreenWeight(int percent) {
      greenWeight = percent;
      rollout.add("weight " + percent);
    }

    @Override
    public void promote() {
      rollout.add("promote");
    }

    @Override
    public void discardGreen() {
      greenWeight = 0;
      rollout.add("discard");
    }

    @Override
    public void rollbackTo(Lock target) {
      rollout.add("rollback " + target.version());
    }

    @Override
    public Ports.CheckResult contract(Lock green) {
      return contract;
    }

    @Override
    public Ports.CheckResult doctorProbe(Lock green) {
      return doctor;
    }

    @Override
    public Ports.CheckResult syntheticDeviceSmoke(Lock green) {
      return smoke;
    }

    @Override
    public List<MetricWindow> window(Ports.Stack stack, Instant from, Instant to) {
      MetricWindow w = stack == Ports.Stack.BLUE ? blue : green;
      if (stack == Ports.Stack.BLUE && greenWeight == 100)
        w = new MetricWindow(w.source(), w.authenticated(), 0, 0, 0, Map.of(), 0, 0, Set.of());
      return List.of(w);
    }

    @Override
    public boolean approved(String environment, Version candidate, int percent) {
      return approve;
    }

    @Override
    public void open(Incident incident) {
      incidents.add(incident);
    }

    @Override
    public void record(AuditEvent event) {
      audit.add(event);
    }

    @Override
    public void page(String environment, String reason) {
      pages.add(reason);
    }
  }
}
