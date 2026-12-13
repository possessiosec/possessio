// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Guard com a política em vigor. Sem política, ou com falha interna, responde 503 {@code guard_unavailable}:
 * nada chega ao backend (BK-G90, BK-X5). Um pacote novo entra inteiro, verificado, ou não entra; o anterior
 * fica em vigor. Com {@link ReleaseBinding}, o contrato de cada requisição é o da release que serve o cluster
 * upstream segundo o manifesto assinado, nunca o que um cabeçalho diz (BK-G50, BK-G51).
 */
public final class GuardService {
  private final Guard guard;
  private final GuardTelemetry telemetry;
  private final BundleVerifier verifier;
  private final ReleaseBinding binding;
  private final AtomicReference<Policy> current = new AtomicReference<>();

  public GuardService(GuardTelemetry telemetry) { this(telemetry, null, null); }

  public GuardService(GuardTelemetry telemetry, BundleVerifier verifier, ReleaseBinding binding) {
    this.guard = new Guard(telemetry);
    this.telemetry = telemetry;
    this.verifier = verifier;
    this.binding = binding;
  }

  /** Instala uma política já verificada (laboratório, testes, embutido). */
  public void install(Policy p) { current.set(java.util.Objects.requireNonNull(p)); }

  /** Verifica e instala um pacote. @return {@code false} se recusado; o anterior continua valendo. */
  public boolean installBundle(SignedEnvelope bundle) {
    if (verifier == null) throw new IllegalStateException("sem verificador de pacote");
    try {
      current.set(verifier.accept(bundle));
      return true;
    } catch (BundleRefusedException e) {
      try {
        telemetry.event(new GuardEvent("bundle_refused", "", "", "bundle", "refused", ""));
      } catch (RuntimeException ignored) {
        // BK-G90
      }
      return false;
    }
  }

  public Policy current() { return current.get(); }

  public Decision evaluate(GuardRequest r) {
    Policy p = current.get();
    if (p == null) return Decision.unavailable();
    try {
      return guard.evaluate(p, r);
    } catch (RuntimeException e) {
      return Decision.unavailable();
    }
  }

  /** Avalia com o contrato da(s) release(s) que servem o cluster agora; os cabeçalhos da requisição não contam. */
  public Decision evaluate(GuardRequest r, String upstreamCluster, Instant now) {
    if (binding == null || verifier == null) return Decision.unavailable();
    try {
      List<ReleaseBinding.Serving> serving = binding.serving(upstreamCluster, now);
      if (serving.isEmpty()) return Decision.unavailable();
      Decision first = null;
      Decision allowed = null;
      for (ReleaseBinding.Serving s : serving) {
        Policy p = verifier.current(s.application(), s.release());
        if (p == null) return Decision.unavailable();
        Decision d = guard.evaluate(p.withPatches(List.of()), r);
        if (first == null) first = d;
        if (d.forwards() && allowed == null) allowed = d;
      }
      if (allowed == null) return first;
      List<Violation> would = new ArrayList<>(allowed.wouldDeny());
      for (ReleaseBinding.Serving s : binding.patchReleases(upstreamCluster, now)) {
        Policy p = verifier.current(s.application(), s.release());
        if (p == null) return Decision.unavailable();
        Decision d = guard.evaluate(p.withOptions(GuardOptions.defaults().patchesOnly()), r);
        if (!d.forwards()) return d;
        would.addAll(d.wouldDeny());
      }
      return Decision.allow(would);
    } catch (RuntimeException e) {
      return Decision.unavailable();
    }
  }
}
