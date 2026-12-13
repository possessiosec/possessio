// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Diz se um conjunto de contratos novo aceita alguma requisição que o atual recusa (alarga). Na dúvida, conta
 * como alargar: padrão trocado, formato trocado ou tipo trocado exigem as duas pessoas do BK-R14.
 */
public final class ContractDiff {
  private ContractDiff() {}

  public static boolean widens(ContractSet old, ContractSet neu) { return !reasons(old, neu).isEmpty(); }

  /** Motivos de alargamento, vazio quando o novo só aperta ou é igual. */
  public static List<String> reasons(ContractSet old, ContractSet neu) {
    List<String> out = new ArrayList<>();
    if (old == null) return out;
    if (!old.application.equals(neu.application)) out.add("application changed");
    if (old.complete && !neu.complete) out.add("contract_set complete → partial");
    if (rank(neu.mode) < rank(old.mode)) out.add("application mode lowered");
    for (RouteContract n : neu.routes) {
      RouteContract o = old.route(n.key());
      if (o == null) {
        if (old.complete) out.add(n.key() + ": new route in a complete set");
        continue;
      }
      route(o, n, out);
    }
    for (RouteContract o : old.routes) {
      if (neu.route(o.key()) == null && !old.complete) out.add(o.key() + ": contract removed from a partial set");
    }
    return out;
  }

  static int rank(Mode m) { return m == Mode.ENFORCE ? 2 : m == Mode.MONITOR ? 1 : 0; }

  private static void route(RouteContract o, RouteContract n, List<String> out) {
    String k = n.key();
    if (rank(n.mode) < rank(o.mode)) out.add(k + ": mode lowered");
    if (n.maxBodyBytes > o.maxBodyBytes) out.add(k + ": max_body_bytes raised");
    if (n.maxDepth > o.maxDepth) out.add(k + ": max_depth raised");
    if (!Objects.equals(o.contentType, n.contentType)) out.add(k + ": content_type changed");
    if (n.opaque && !o.opaque) out.add(k + ": body became opaque");
    if (o.body != null && n.body != null) schema(o.body, n.body, k + " body", out);
    else if (o.body != null) out.add(k + ": body contract removed");
    params(o.pathParams, n.pathParams, k + " path", out);
    params(o.query, n.query, k + " query", out);
  }

  private static void params(Map<String, Schema> o, Map<String, Schema> n, String where, List<String> out) {
    for (Map.Entry<String, Schema> e : n.entrySet()) {
      Schema os = o.get(e.getKey());
      if (os == null) out.add(where + ": parameter added");
      else schema(os, e.getValue(), where + ":" + e.getKey(), out);
    }
  }

  static void schema(Schema o, Schema n, String where, List<String> out) {
    if (o.kind != n.kind) { out.add(where + ": type changed"); return; }
    if (n.nullable && !o.nullable) out.add(where + ": became nullable");
    if (o.maxLength != null && (n.maxLength == null || n.maxLength > o.maxLength)) out.add(where + ": max_length raised");
    if (o.minLength != null && (n.minLength == null || n.minLength < o.minLength)) out.add(where + ": min_length lowered");
    if (o.pattern != null && (n.pattern == null || !n.pattern.source().equals(o.pattern.source()))) out.add(where + ": pattern changed");
    if (o.format != null && !o.format.equals(n.format)) out.add(where + ": format changed");
    if (o.enumValues != null && (n.enumValues == null || !o.enumValues.containsAll(n.enumValues))) out.add(where + ": enum widened");
    if (o.minimum != null && (n.minimum == null || n.minimum.compareTo(o.minimum) < 0)) out.add(where + ": minimum lowered");
    if (o.maximum != null && (n.maximum == null || n.maximum.compareTo(o.maximum) > 0)) out.add(where + ": maximum raised");
    if (o.maxItems != null && (n.maxItems == null || n.maxItems > o.maxItems)) out.add(where + ": max_items raised");
    if (o.minItems != null && (n.minItems == null || n.minItems < o.minItems)) out.add(where + ": min_items lowered");
    if (o.maxFields != null && (n.maxFields == null || n.maxFields > o.maxFields)) out.add(where + ": max_fields raised");
    if (o.kind == Schema.Kind.ARRAY) schema(o.items, n.items, where + "/items", out);
    if (o.kind == Schema.Kind.OBJECT) {
      if (n.additionalAllowed && !o.additionalAllowed) out.add(where + ": additional fields allowed");
      for (String r : o.required) if (!n.required.contains(r)) out.add(where + ": " + r + " no longer required");
      for (Map.Entry<String, Schema> e : n.properties.entrySet()) {
        Schema os = o.properties.get(e.getKey());
        if (os == null) { if (!o.additionalAllowed) out.add(where + ": field added"); }
        else schema(os, e.getValue(), where + "/" + e.getKey(), out);
      }
    }
  }

  /** Patches: tirar, trocar ou rebaixar um patch alarga; acrescentar só restringe. */
  static List<String> patchReasons(List<VirtualPatch> old, List<VirtualPatch> neu) {
    List<String> out = new ArrayList<>();
    for (VirtualPatch o : old) {
      VirtualPatch n = neu.stream().filter(p -> p.id.equals(o.id)).findFirst().orElse(null);
      if (n == null) { out.add("patch " + o.id + " removed"); continue; }
      if (!java.util.Arrays.equals(o.canonicalBytes(), n.canonicalBytes()) && !sameExceptMode(o, n)) out.add("patch " + o.id + " changed");
      if (rank(n.mode) < rank(o.mode)) out.add("patch " + o.id + " mode lowered");
    }
    return out;
  }

  static boolean sameExceptMode(VirtualPatch a, VirtualPatch b) {
    return java.util.Arrays.equals(GuardBundle.withoutMode(a), GuardBundle.withoutMode(b));
  }

  /** Mesmos contratos, só com modos iguais ou mais baixos (rebaixamento aprovado antes, BK-G33, BK-G66). */
  static boolean onlyModesLowered(ContractSet old, ContractSet neu) {
    if (!java.util.Arrays.equals(GuardBundle.withoutModes(old), GuardBundle.withoutModes(neu))) return false;
    if (rank(neu.mode) > rank(old.mode)) return false;
    for (RouteContract n : neu.routes) if (rank(n.mode) > rank(old.route(n.key()).mode)) return false;
    return true;
  }
}
