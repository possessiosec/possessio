// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Qual release serve cada cluster upstream, só a partir de manifestos assinados pelo pipeline (BK-G50).
 * Num deploy em andamento, quando o proxy não roteia por subconjunto, vale a união N ∪ N-1 por uma janela
 * limitada (padrão 2 h); os patches da N-1 continuam valendo até o manifesto confirmar que nenhuma instância
 * dela serve (BK-G51).
 */
public final class ReleaseBinding {
  private final Map<String, PublicKey> pipelines;
  private final Duration unionWindow;
  private final GuardTelemetry telemetry;
  private final Map<String, Cluster> clusters = new ConcurrentHashMap<>();
  private final Map<String, ReleaseManifest> manifests = new ConcurrentHashMap<>();

  /** Release servida, a anterior, quando o deploy começou, e releases antigas ainda não confirmadas como fora. */
  private record Cluster(ReleaseManifest current, ReleaseManifest previous, Instant since, Set<String> unconfirmed) {}

  /** Uma release que serve o cluster agora: aplicação e id. */
  public record Serving(String application, String release) {}

  public ReleaseBinding(Map<String, PublicKey> pipelines, Duration unionWindow, GuardTelemetry telemetry) {
    this.pipelines = Map.copyOf(pipelines);
    this.unionWindow = unionWindow;
    this.telemetry = telemetry;
  }

  /** Aceita um manifesto assinado. @throws CompileException se a assinatura ou o conteúdo forem inválidos. */
  public synchronized ReleaseManifest accept(SignedEnvelope env, Instant now) {
    ReleaseManifest m = ReleaseManifest.verify(env, pipelines);
    manifests.put(m.application + "@" + m.release, m);
    Cluster c = clusters.get(m.upstreamCluster);
    if (c == null) {
      clusters.put(m.upstreamCluster, new Cluster(m, null, now, Set.of()));
    } else if (!c.current.release.equals(m.release)) {
      Set<String> unconfirmed = new LinkedHashSet<>(c.unconfirmed);
      unconfirmed.add(c.current.release);
      clusters.put(m.upstreamCluster, new Cluster(m, c.current, now, Set.copyOf(unconfirmed)));
      emit("rollout_started", m, c.current.release);
    }
    return m;
  }

  /** O manifesto confirma que nenhuma instância da release serve mais o cluster. */
  public synchronized void confirmRetired(String cluster, String release) {
    Cluster c = clusters.get(cluster);
    if (c == null) return;
    Set<String> u = new LinkedHashSet<>(c.unconfirmed);
    u.remove(release);
    ReleaseManifest prev = c.previous != null && c.previous.release.equals(release) ? null : c.previous;
    clusters.put(cluster, new Cluster(c.current, prev, c.since, Set.copyOf(u)));
    emit("release_retired", c.current, release);
  }

  /** Releases cujo contrato vale agora no cluster: a atual e, dentro da janela, a anterior. */
  public List<Serving> serving(String cluster, Instant now) {
    Cluster c = clusters.get(cluster);
    if (c == null) return List.of();
    List<Serving> out = new ArrayList<>();
    out.add(new Serving(c.current.application, c.current.release));
    if (c.previous != null && now.isBefore(c.since.plus(unionWindow))) out.add(new Serving(c.previous.application, c.previous.release));
    return out;
  }

  /** Releases cujos patches valem agora: as que servem e as antigas ainda não confirmadas como fora. */
  public List<Serving> patchReleases(String cluster, Instant now) {
    Cluster c = clusters.get(cluster);
    if (c == null) return List.of();
    List<Serving> out = new ArrayList<>(serving(cluster, now));
    for (String r : c.unconfirmed) {
      Serving s = new Serving(c.current.application, r);
      if (!out.contains(s)) out.add(s);
    }
    return out;
  }

  public ReleaseManifest manifest(String application, String release) { return manifests.get(application + "@" + release); }

  /** Manifesto da release que serve o cluster agora, ou {@code null}. */
  public ReleaseManifest currentManifest(String cluster) {
    Cluster c = clusters.get(cluster);
    return c == null ? null : c.current;
  }

  private void emit(String kind, ReleaseManifest m, String detail) {
    try {
      telemetry.event(new GuardEvent(kind, m.application, m.release, m.upstreamCluster, detail, ""));
    } catch (RuntimeException ignored) {
      // BK-G90
    }
  }
}
