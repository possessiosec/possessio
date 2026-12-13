// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Aprendizado que só propõe (BK-G60). MVP: aprende {@code max_length} e {@code format} dos campos de texto
 * declarados no corpo de uma rota e propõe a rota em {@code enforce}. Nunca alarga: o proposto é sempre a
 * interseção com o contrato atual (o que passaria do atual vira só "valor raro" para revisão, BK-G63).
 * <ul>
 *   <li>Exclui recusadas, desviadas, lista de exceção, incidente aberto, release não assinada e identidades
 *       novas (BK-G61).</li>
 *   <li>Nenhuma identidade, aparelho ou origem passa de 5 % das amostras de um campo (BK-G61).</li>
 *   <li>Um tamanho só sustenta o limite se visto em pelo menos 3 identidades distintas.</li>
 *   <li>20 % da janela, escolhidos por hash do id da amostra, ficam fora da inferência e testam a proposta
 *       (BK-G64).</li>
 * </ul>
 */
public final class Learner {
  static final double CAP = 0.05;
  static final int MIN_IDENTITY_AGE_DAYS = 7;
  static final int MIN_SUPPORT = 3;
  static final int HELD_OUT_PERCENT = 20;

  /** {@code true} se a amostra fica na parte separada da janela (determinístico pelo id). */
  public static boolean isHeldOut(String sampleId) {
    try {
      byte[] h = MessageDigest.getInstance("SHA-256").digest(sampleId.getBytes(StandardCharsets.UTF_8));
      return (((h[0] & 0xff) << 8) | (h[1] & 0xff)) % 100 < HELD_OUT_PERCENT;
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  static boolean excluded(Sample s) {
    return s.refused || s.diverted || s.exceptionList || s.openIncident || !s.signedRelease || s.identityAgeDays < MIN_IDENTITY_AGE_DAYS;
  }

  @SuppressWarnings("unchecked")
  public Proposal propose(ContractSet current, String routeKey, List<Sample> samples) {
    RouteContract rc = current.route(routeKey);
    if (rc == null) throw new IllegalArgumentException("rota não declarada");
    List<Sample> route = new ArrayList<>();
    for (Sample s : samples) if (s.route.equals(routeKey) && s.release.equals(current.release)) route.add(s);
    boolean allSigned = route.stream().allMatch(s -> s.signedRelease);
    boolean incident = route.stream().anyMatch(s -> s.openIncident);
    List<Sample> kept = new ArrayList<>(), train = new ArrayList<>(), held = new ArrayList<>();
    for (Sample s : route) if (!excluded(s)) kept.add(s);
    kept.sort(Comparator.comparing((Sample s) -> s.at).thenComparing(s -> s.id));
    for (Sample s : kept) (isHeldOut(s.id) ? held : train).add(s);

    Map<String, Schema> fields = new LinkedHashMap<>();
    if (rc.body != null) textFields(rc.body, "", fields);
    Map<String, Integer> maxLengths = new LinkedHashMap<>();
    Map<String, String> formats = new LinkedHashMap<>();
    long rare = 0;
    double maxShare = 0;
    for (Map.Entry<String, Schema> f : fields.entrySet()) {
      String ptr = f.getKey();
      List<Sample> eligible = new ArrayList<>();
      for (Sample s : train) if (s.fields.containsKey(ptr)) eligible.add(s);
      List<Sample> capped = cap(eligible);
      if (capped.isEmpty()) continue;
      maxShare = Math.max(maxShare, share(capped));
      Map<String, Integer> perIdentity = new HashMap<>();
      Set<String> common = null;
      for (Sample s : capped) {
        Sample.Shape sh = s.fields.get(ptr);
        perIdentity.merge(s.identity, sh.length(), Math::max);
        if (common == null) common = new LinkedHashSet<>(sh.formats());
        else common.retainAll(sh.formats());
      }
      if (perIdentity.size() < MIN_SUPPORT) continue;
      List<Integer> maxes = new ArrayList<>(perIdentity.values());
      maxes.sort(Comparator.reverseOrder());
      int supported = maxes.get(MIN_SUPPORT - 1);
      for (Sample s : capped) if (s.fields.get(ptr).length() > supported) rare++;
      Integer cur = f.getValue().maxLength;
      int proposed = cur == null ? supported : Math.min(cur, supported);
      maxLengths.put(ptr, proposed);
      if (f.getValue().format == null && common != null && !common.isEmpty()) {
        formats.put(ptr, common.stream().sorted().findFirst().get());
      }
    }

    Map<String, Object> tree = (Map<String, Object>) StrictJson.parse(current.canonicalBytes());
    for (Object o : (List<Object>) tree.get("routes")) {
      Map<String, Object> r = (Map<String, Object>) o;
      if (!(r.get("method") + " " + r.get("path")).equals(routeKey)) continue;
      r.put("mode", "enforce");
      for (Map.Entry<String, Integer> e : maxLengths.entrySet()) node(r, e.getKey()).put("max_length", (long) e.getValue());
      for (Map.Entry<String, String> e : formats.entrySet()) node(r, e.getKey()).put("format", e.getValue());
    }
    ContractSet proposed = ContractCompiler.compileTree(tree);

    int refusals = 0;
    for (Sample s : held) {
      for (Map.Entry<String, Integer> e : maxLengths.entrySet()) {
        Sample.Shape sh = s.fields.get(e.getKey());
        if (sh == null) continue;
        String fmt = formats.get(e.getKey());
        if (sh.length() > e.getValue() || (fmt != null && !sh.formats().contains(fmt))) { refusals++; break; }
      }
    }
    Set<String> identities = new LinkedHashSet<>(), releases = new LinkedHashSet<>();
    for (Sample s : kept) { identities.add(s.identity); releases.add(s.release); }
    long span = kept.isEmpty() ? 0 : Duration.between(kept.get(0).at, kept.get(kept.size() - 1).at).toDays();
    Proposal.Coverage cov = new Proposal.Coverage(kept.size(), identities.size(), span, Set.copyOf(releases), rare, maxShare, allSigned, incident);
    return new Proposal(current, proposed, routeKey, cov, refusals, maxLengths);
  }

  private static void textFields(Schema s, String path, Map<String, Schema> out) {
    if (s.kind != Schema.Kind.OBJECT) return;
    for (Map.Entry<String, Schema> e : s.properties.entrySet()) {
      String p = path + "/" + e.getKey();
      if (e.getValue().kind == Schema.Kind.STRING && e.getValue().enumValues == null) out.put(p, e.getValue());
      else textFields(e.getValue(), p, out);
    }
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> node(Map<String, Object> route, String ptr) {
    Map<String, Object> n = (Map<String, Object>) route.get("body");
    for (String part : ptr.substring(1).split("/")) n = (Map<String, Object>) ((Map<String, Object>) n.get("properties")).get(part);
    return n;
  }

  /** Teto por identidade, aparelho e origem, recalculado até caber em 5 % do que sobra. */
  static List<Sample> cap(List<Sample> eligible) {
    int cap = Math.max(1, (int) Math.floor(CAP * eligible.size()));
    List<Sample> kept = eligible;
    for (int round = 0; round < 32; round++) {
      Map<String, Integer> id = new HashMap<>(), dev = new HashMap<>(), src = new HashMap<>();
      List<Sample> next = new ArrayList<>();
      for (Sample s : eligible) {
        if (id.getOrDefault(s.identity, 0) >= cap || dev.getOrDefault(s.device, 0) >= cap || src.getOrDefault(s.source, 0) >= cap) continue;
        id.merge(s.identity, 1, Integer::sum);
        dev.merge(s.device, 1, Integer::sum);
        src.merge(s.source, 1, Integer::sum);
        next.add(s);
      }
      kept = next;
      int newCap = Math.max(1, (int) Math.floor(CAP * kept.size()));
      if (newCap >= cap) break;
      cap = newCap;
    }
    return kept;
  }

  private static double share(List<Sample> kept) {
    Map<String, Integer> id = new HashMap<>(), dev = new HashMap<>(), src = new HashMap<>();
    int max = 0;
    for (Sample s : kept) {
      max = Math.max(max, id.merge(s.identity, 1, Integer::sum));
      max = Math.max(max, dev.merge(s.device, 1, Integer::sum));
      max = Math.max(max, src.merge(s.source, 1, Integer::sum));
    }
    return kept.isEmpty() ? 0 : (double) max / kept.size();
  }
}
