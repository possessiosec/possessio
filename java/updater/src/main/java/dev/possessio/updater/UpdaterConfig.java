// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Configuração de um updater, um por ambiente. Os padrões seguem a spec: ciclo semanal (BK-U10),
 * canário 1 → 100 % (BK-U30), observação de 48 h dentro de 24 a 72 h (BK-U40), sem freio (BK-U33),
 * e privilégio mínimo: só os namespaces da suíte, credencial curta (BK-U50).
 */
public record UpdaterConfig(
    String environment,
    ChannelSource channel,
    String expectedSigner,
    Duration interval,
    CanaryPlan plan,
    Thresholds thresholds,
    Duration observation,
    Brake brake,
    List<Freeze> freezes,
    Freeze.InProgress onFreeze,
    Set<String> namespaces,
    Duration credentialTtl,
    int badAfterFailures) {
  public static final Duration MIN_OBSERVATION = Duration.ofHours(24);
  public static final Duration MAX_OBSERVATION = Duration.ofHours(72);
  public static final Duration MAX_CREDENTIAL_TTL = Duration.ofHours(1);

  public UpdaterConfig {
    Objects.requireNonNull(channel, "channel");
    Objects.requireNonNull(plan, "plan");
    Objects.requireNonNull(thresholds, "thresholds");
    Objects.requireNonNull(brake, "brake");
    Objects.requireNonNull(onFreeze, "onFreeze");
    if (environment == null || environment.isBlank()) throw new IllegalArgumentException("ambiente sem nome");
    if (expectedSigner == null || expectedSigner.isBlank())
      throw new IllegalArgumentException("assinante esperado vazio");
    if (interval.compareTo(Duration.ofHours(1)) < 0)
      throw new IllegalArgumentException("ciclo abaixo de 1 h");
    if (observation.compareTo(MIN_OBSERVATION) < 0 || observation.compareTo(MAX_OBSERVATION) > 0)
      throw new IllegalArgumentException("observação fora de 24 a 72 h (BK-U40)");
    freezes = List.copyOf(freezes);
    namespaces = Set.copyOf(namespaces);
    if (namespaces.isEmpty()) throw new IllegalArgumentException("sem namespace da suíte (BK-U50)");
    for (String ns : namespaces) {
      String n = ns.toLowerCase(Locale.ROOT);
      if (n.isBlank() || n.contains("*") || n.equals("default") || n.startsWith("kube-"))
        throw new IllegalArgumentException("namespace fora do escopo da suíte: " + ns + " (BK-U50)");
    }
    if (credentialTtl.isNegative()
        || credentialTtl.isZero()
        || credentialTtl.compareTo(MAX_CREDENTIAL_TTL) > 0)
      throw new IllegalArgumentException("credencial do updater acima de 1 h (BK-U50)");
    if (badAfterFailures < 1) throw new IllegalArgumentException("badAfterFailures abaixo de 1");
  }

  public static UpdaterConfig defaults(
      String environment, ChannelSource channel, String expectedSigner, Set<String> namespaces) {
    return new UpdaterConfig(
        environment,
        channel,
        expectedSigner,
        Duration.ofDays(7),
        CanaryPlan.defaults(),
        Thresholds.defaults(),
        Duration.ofHours(48),
        Brake.none(),
        List.of(),
        Freeze.InProgress.ROLLBACK,
        namespaces,
        Duration.ofMinutes(15),
        2);
  }

  public UpdaterConfig withBrake(Brake b) {
    return new UpdaterConfig(environment, channel, expectedSigner, interval, plan, thresholds,
        observation, b, freezes, onFreeze, namespaces, credentialTtl, badAfterFailures);
  }

  public UpdaterConfig withFreezes(List<Freeze> f, Freeze.InProgress on) {
    return new UpdaterConfig(environment, channel, expectedSigner, interval, plan, thresholds,
        observation, brake, f, on, namespaces, credentialTtl, badAfterFailures);
  }

  public boolean frozenAt(java.time.Instant t) {
    return freezes.stream().anyMatch(f -> f.covers(t));
  }
}
