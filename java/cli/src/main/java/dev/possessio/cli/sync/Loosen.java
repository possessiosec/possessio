// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import dev.possessio.cli.sync.Schema.RouteSpec;
import dev.possessio.cli.sync.Schema.Trust;
import dev.possessio.server.Jwk;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Regra de afrouxamento do control-plane-sync §5.1, a mesma do {@code cpsync.Loosenings} Go. */
final class Loosen {
  private Loosen() {}

  static final Map<String, Integer> REQUIRE_RANK = Map.of("dbsc-or-dpop", 0, "dpop", 1, "dpop+device", 2, "dpop+device+mtls", 3);
  static final Map<String, Integer> MODE_RANK = Map.of("off", 0, "monitor", 1, "enforce", 2);
  static final RouteSpec DEFAULT = new RouteSpec("default", "/**", List.of(), "", "", "dpop", List.of(), "", "enforce", "", "", null, null, Map.of());

  static boolean stronger(String n, String o) {
    if (n.equals(o) || o.equals("dbsc-or-dpop")) return true;
    Integer rn = REQUIRE_RANK.get(n);
    Integer ro = REQUIRE_RANK.get(o);
    return rn != null && ro != null && rn >= ro;
  }

  static boolean superset(List<String> n, List<String> o) { return new HashSet<>(n).containsAll(o); }

  static boolean asStrict(RouteSpec n, RouteSpec o) {
    return stronger(n.require(), o.require()) && superset(n.stepUp(), o.stepUp()) && (o.acr().isEmpty() || n.acr().equals(o.acr()));
  }

  static boolean relaxed(String mode) { return mode.equals("monitor") || mode.equals("off"); }

  static String key(String base) {
    String k = base.toLowerCase(Locale.ROOT);
    if (k.length() > 1 && k.endsWith("/")) k = k.substring(0, k.length() - 1);
    return k.isEmpty() ? "/" : k;
  }

  static boolean prefix(RouteSpec r) { return r.match().endsWith("/**"); }

  static String pathKey(RouteSpec r) { return prefix(r) ? key(r.match().substring(0, r.match().length() - 3)) : key(r.match()); }

  static boolean under(String x, String p) { return p.equals("/") || x.equals(p) || x.startsWith(p + "/"); }

  static boolean overlaps(RouteSpec a, RouteSpec b) {
    if (!a.methods().isEmpty() && !b.methods().isEmpty() && Collections.disjoint(a.methods(), b.methods())) return false;
    String ka = pathKey(a), kb = pathKey(b);
    boolean pa = prefix(a), pb = prefix(b);
    if (pa && pb) return under(ka, kb) || under(kb, ka);
    if (pa) return under(kb, ka);
    if (pb) return under(ka, kb);
    return ka.equals(kb);
  }

  /** Rota anterior abrange todos os métodos e caminhos da nova ({@code coversRoute} do Go). */
  static boolean covers(RouteSpec old, RouteSpec next) {
    if (!old.methods().isEmpty() && (next.methods().isEmpty() || !superset(old.methods(), next.methods()))) return false;
    String ok = pathKey(old), nk = pathKey(next);
    if (prefix(old)) return under(nk, ok);
    return !prefix(next) && ok.equals(nk);
  }

  /** Backend efetivo: sem o campo, o gate usa o id da rota, nunca "nenhum" ({@code backendOf} do Go). */
  static String backendOf(RouteSpec r) { return r.backend().isEmpty() ? r.id() : r.backend(); }

  /** Mudanças que afrouxam ou cuja segurança não foi comprovada; {@code indeterminate} marca as segundas. */
  record Classification(List<String> loosened, boolean indeterminate) {}

  static List<String> loosenings(State st, Verifier.Bundle b) { return classify(st, b).loosened(); }

  /** {@code classifyPolicyChange} do Go: distingue a mudança comprovadamente permissiva da indeterminada. */
  static Classification classify(State st, Verifier.Bundle b) {
    List<String> out = new ArrayList<>();
    boolean indeterminate = false;
    Map<String, RouteSpec> old = new LinkedHashMap<>();
    for (RouteSpec r : st.policy().routes()) old.put(r.id(), r);
    Map<String, RouteSpec> now = new LinkedHashMap<>();
    for (RouteSpec r : b.policy.routes()) now.put(r.id(), r);
    for (RouteSpec o : st.policy().routes()) {
      RouteSpec n = now.get(o.id());
      String id = "route " + o.id();
      if (n == null) {
        out.add(id + ": removed");
        continue;
      }
      if (!n.match().equals(o.match()) || !new HashSet<>(n.methods()).equals(new HashSet<>(o.methods())) || !n.origin().equals(o.origin())
          || !backendOf(n).equals(backendOf(o))) out.add(id + ": match");
      if (!stronger(n.require(), o.require())) out.add(id + ": require " + o.require() + " -> " + n.require());
      if (!superset(n.stepUp(), o.stepUp())) out.add(id + ": stepUp");
      if (!o.acr().isEmpty() && !n.acr().equals(o.acr())) out.add(id + ": acr");
      if (MODE_RANK.get(n.mode()) < MODE_RANK.get(o.mode())) out.add(id + ": mode " + o.mode() + " -> " + n.mode());
      else if (relaxed(n.mode()) && relaxed(o.mode()) && n.expiresAt().isAfter(o.expiresAt())) out.add(id + ": " + n.mode() + " extended");
    }
    // Mesma regra do Go: a primeira rota da origem padrão declara um host novo e muda a escolha por host do gate.
    boolean defaultOriginKnown = st.policy().routes().isEmpty()
        || st.policy().routes().stream().anyMatch(o -> o.origin().isEmpty());
    for (RouteSpec n : b.policy.routes()) {
      if (old.containsKey(n.id())) continue;
      String id = "route " + n.id();
      if (n.origin().isEmpty() && !defaultOriginKnown) {
        indeterminate = true;
        out.add(id + ": first route on the default origin changes host selection");
      }
      boolean isRelaxed = relaxed(n.mode());
      if (isRelaxed) out.add(id + ": new in " + n.mode());
      boolean weaker = !asStrict(n, DEFAULT);
      boolean redirects = false, destinationProven = false, overlapsAny = false;
      for (RouteSpec o : st.policy().routes()) {
        if (!overlaps(n, o)) continue;
        overlapsAny = true;
        if (!asStrict(n, o)) weaker = true;
        // Rota nova por cima de uma existente, com outra origem ou outro backend: muda para onde vai o tráfego.
        boolean sameDestination = n.origin().equals(o.origin()) && backendOf(n).equals(backendOf(o));
        redirects = redirects || !sameDestination;
        destinationProven = destinationProven || (sameDestination && covers(o, n));
      }
      // Fora de qualquer rota existente o tráfego era da rota padrão: só é o mesmo destino com a origem padrão e o
      // backend "default" escrito. O backend implícito é o id da rota (como no gate).
      if (!overlapsAny && n.origin().isEmpty() && backendOf(n).equals(DEFAULT.id())) destinationProven = true;
      if (!destinationProven) {
        indeterminate = true; // o estado de sync não tem a origem da rota padrão: não presumir equivalência
        out.add(id + ": default destination equivalence unknown");
      }
      if (redirects && !isRelaxed) out.add(id + ": new and redirects an overlapping route");
      if (weaker && !isRelaxed) out.add(id + ": new and weaker than an overlapping route");
    }
    if (st.policy().posture().paranoia() && !b.policy.posture().paranoia()) out.add("posture: paranoia -> normal"); // BK-O11
    Set<String> stCa = st.trust().deviceCaSet(), stJwks = st.trust().jwksSet();
    if (!stCa.containsAll(b.trust.deviceCaSet())) out.add("deviceCa: added");
    if (!stJwks.containsAll(b.trust.jwksSet())) out.add("jwks: added");
    if (unknownJwksBindings(st.trust(), b.trust)) {
      indeterminate = true;
      out.add("jwks: retained key binding equivalence unknown");
    }
    if (st.trust().hasDeviceCa() && !b.trust.hasDeviceCa()) out.add("deviceCa: dropped");
    if (st.trust().hasJwks() && !b.trust.hasJwks()) out.add("jwks: dropped");
    if (st.trust().hasCrl() && !b.trust.hasCrl()) out.add("crl: dropped");
    // Tirar um certificado da lista de revogados devolve a ele o acesso: é afrouxamento, como largar a lista.
    if (st.trust().hasCrl() && b.trust.hasCrl() && !b.trust.revoked().containsAll(st.trust().revoked())) out.add("crl: entry removed");
    Collections.sort(out);
    return new Classification(out, indeterminate);
  }

  /**
   * O thumbprint identifica o material da chave, não o vínculo publicado (kid e metadados): mudar esses dados numa
   * chave mantida não é remoção comprovadamente restritiva nem a mesma política ({@code unknownJWKSBindings} do Go).
   */
  static boolean unknownJwksBindings(Trust old, Trust next) {
    Map<String, Set<String>> before = new HashMap<>();
    for (Map<String, Object> k : old.jwks()) {
      String[] e = binding(k);
      if (e == null) return true;
      before.computeIfAbsent(e[0], x -> new HashSet<>()).add(e[1]);
    }
    for (Map<String, Object> k : next.jwks()) {
      String[] e = binding(k);
      if (e == null) return true;
      Set<String> bindings = before.get(e[0]);
      if (bindings != null && !bindings.contains(e[1])) return true;
    }
    return false;
  }

  private static String[] binding(Map<String, Object> k) {
    try {
      Map<String, Object> pub = new LinkedHashMap<>();
      for (String m : List.of("kty", "crv", "x", "y")) pub.put(m, k.get(m));
      return new String[] {Jwk.thumbprint(pub), Canonical.write(k)};
    } catch (RuntimeException e) {
      return null;
    }
  }
}
