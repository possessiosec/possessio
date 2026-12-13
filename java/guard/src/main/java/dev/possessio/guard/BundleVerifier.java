// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Verifica pacotes do guard e guarda o último válido por aplicação e release (BK-R, BK-G81). Regras:
 * <ul>
 *   <li>sequência sempre crescente (sem voltar atrás por reenvio);</li>
 *   <li>{@code human}: ao menos uma pessoa; se alarga contrato ou patch, duas pessoas distintas (BK-R14);</li>
 *   <li>{@code auto_promotion}: chave do plano de controle, só aperta e não traz patch novo (BK-G62, BK-G65);</li>
 *   <li>{@code auto_demotion}: chave do plano de controle, só volta a uma versão já aceita ou baixa modos
 *       (afrouxamento aprovado antes, BK-G33, BK-G66).</li>
 * </ul>
 * A chave do plano de controle nunca assina um pacote {@code human}, e a das pessoas não substitui a do plano.
 */
public final class BundleVerifier {
  private final Map<String, PublicKey> humans;
  private final Map<String, PublicKey> controlPlane;
  private final Map<String, State> state = new ConcurrentHashMap<>();
  private volatile Policy last;

  private record State(Policy policy, long sequence, Set<String> history) {}

  public BundleVerifier(Map<String, PublicKey> humans, Map<String, PublicKey> controlPlane) {
    this.humans = Map.copyOf(humans);
    this.controlPlane = Map.copyOf(controlPlane);
  }

  public Policy current(String application, String release) {
    State s = state.get(application + "@" + release);
    return s == null ? null : s.policy;
  }

  /** Última política aceita, de qualquer release (uso sem manifesto, laboratório). */
  public Policy last() { return last; }

  public long sequence(String application, String release) {
    State s = state.get(application + "@" + release);
    return s == null ? 0 : s.sequence;
  }

  /** @throws BundleRefusedException com o motivo; o estado não muda. */
  @SuppressWarnings("unchecked")
  public synchronized Policy accept(SignedEnvelope env) {
    Object root;
    try {
      root = StrictJson.parse(env.payload());
    } catch (AmbiguousInputException e) {
      throw new BundleRefusedException("bundle is not strict JSON");
    }
    if (!(root instanceof Map)) throw new BundleRefusedException("bundle must be an object");
    Map<String, Object> m = (Map<String, Object>) root;
    if (!GuardBundle.FORMAT.equals(m.get("format"))) throw new BundleRefusedException("format must be " + GuardBundle.FORMAT);
    if (!(m.get("sequence") instanceof Long seq) || seq <= 0) throw new BundleRefusedException("bad sequence");
    GuardBundle.Kind kind;
    try {
      kind = GuardBundle.Kind.valueOf(String.valueOf(m.get("kind")).toUpperCase(java.util.Locale.ROOT));
    } catch (IllegalArgumentException e) {
      throw new BundleRefusedException("bad kind");
    }
    ContractSet contracts;
    List<VirtualPatch> patches = new ArrayList<>();
    try {
      contracts = ContractCompiler.compileTree(m.get("contracts"));
      if (!(m.get("patches") instanceof List<?> pl)) throw new BundleRefusedException("patches must be a list");
      for (Object p : pl) patches.add(VirtualPatch.compile(CanonicalJson.write(p), contracts));
    } catch (CompileException e) {
      throw new BundleRefusedException("bundle does not compile: " + e.getMessage());
    }
    String key = contracts.application + "@" + contracts.release;
    State cur = state.get(key);
    if (cur != null && seq <= cur.sequence) throw new BundleRefusedException("sequence " + seq + " is not after " + cur.sequence);
    List<String> people = env.validSigners("human", humans);
    List<String> plane = env.validSigners("control_plane", controlPlane);
    Policy policy = Policy.of(contracts, patches);
    switch (kind) {
      case HUMAN: {
        if (people.isEmpty()) throw new BundleRefusedException("human bundle without a valid human signature");
        if (cur != null) {
          List<String> widen = new ArrayList<>(ContractDiff.reasons(cur.policy.contracts, contracts));
          widen.addAll(ContractDiff.patchReasons(cur.policy.patches, patches));
          if (!widen.isEmpty() && people.size() < 2) {
            throw new BundleRefusedException("widening needs two distinct human signatures (BK-R14): " + widen);
          }
        }
        break;
      }
      case AUTO_PROMOTION: {
        if (plane.isEmpty()) throw new BundleRefusedException("promotion without a valid control plane signature");
        if (cur == null) throw new BundleRefusedException("promotion needs a human-signed version first");
        List<String> widen = ContractDiff.reasons(cur.policy.contracts, contracts);
        if (!widen.isEmpty()) throw new BundleRefusedException("automatic promotion may only tighten: " + widen);
        if (!samePatches(cur.policy.patches, patches, false)) throw new BundleRefusedException("automatic promotion cannot change patches");
        break;
      }
      case AUTO_DEMOTION: {
        if (plane.isEmpty()) throw new BundleRefusedException("demotion without a valid control plane signature");
        if (cur == null) throw new BundleRefusedException("nothing to demote");
        boolean known = cur.history.contains(contracts.digest()) || ContractDiff.onlyModesLowered(cur.policy.contracts, contracts);
        if (!known) throw new BundleRefusedException("demotion must return to an accepted version or only lower modes");
        if (!samePatches(cur.policy.patches, patches, true)) throw new BundleRefusedException("demotion may only lower patch modes");
        break;
      }
      default:
        throw new BundleRefusedException("bad kind");
    }
    Set<String> history = new HashSet<>(cur == null ? Set.of() : cur.history);
    history.add(contracts.digest());
    state.put(key, new State(policy, seq, Set.copyOf(history)));
    last = policy;
    return policy;
  }

  private static boolean samePatches(List<VirtualPatch> old, List<VirtualPatch> neu, boolean modesMayDrop) {
    if (old.size() != neu.size()) return false;
    for (VirtualPatch o : old) {
      VirtualPatch n = neu.stream().filter(p -> p.id.equals(o.id)).findFirst().orElse(null);
      if (n == null || !ContractDiff.sameExceptMode(o, n)) return false;
      if (modesMayDrop ? ContractDiff.rank(n.mode) > ContractDiff.rank(o.mode) : n.mode != o.mode) return false;
    }
    return true;
  }
}
