// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Avaliador do guard, chamado pelo núcleo de decisão do gate depois de identidade e posse (S-0014, BK-E21).
 * Ordem: ambiguidade de alvo e cabeçalhos, rota, parâmetros, corpo (ambiguidade e contrato). Só lê a
 * requisição; o veredito diz se repassa os bytes originais (BK-G21). Sem estado: a política vem de fora.
 */
public final class Guard {
  private final GuardTelemetry telemetry;

  public Guard(GuardTelemetry telemetry) { this.telemetry = telemetry; }

  public Decision evaluate(Policy policy, GuardRequest r) {
    long t0 = System.nanoTime();
    Eval e = new Eval(policy, r);
    try {
      return e.run();
    } finally {
      long dt = System.nanoTime() - t0;
      String key = e.route == null ? "unmatched" : e.route.key();
      safeLatency(key, dt);
      Long budget = policy.options.latencyBudgetFor(e.route);
      if (budget != null && dt > budget) {
        emit("latency_budget_exceeded", policy.contracts, key, "latency", "");
      }
    }
  }

  private void safeLatency(String key, long dt) {
    try { telemetry.latency(key, dt); } catch (RuntimeException ignored) { /* BK-G90 */ }
  }

  void emit(String kind, ContractSet c, String subject, String detail, String path) {
    try {
      telemetry.event(new GuardEvent(kind, c.application, c.release, subject, detail, path));
    } catch (RuntimeException ignored) {
      // BK-G90: falha da telemetria nunca muda a decisão
    }
  }

  private final class Eval {
    final Policy policy;
    final ContractSet set;
    final GuardRequest r;
    RouteContract route;
    Object jsonBody;
    List<Map.Entry<String, String>> formPairs;
    final Map<String, String> pathValues = new LinkedHashMap<>();

    Eval(Policy p, GuardRequest r) { this.policy = p; this.set = p.contracts; this.r = r; }

    Decision run() {
      if (set.mode == Mode.OFF) return Decision.allow(List.of());
      Target t = null;
      try {
        t = Target.parse(r.target());
        headers();
      } catch (AmbiguousInputException ex) {
        Decision d = verdict(set.mode, Violation.ambiguous(ex.type(), ex.path()), "unmatched");
        if (!d.forwards()) return d;
        if (t == null) return ambiguousTarget(d);
        // cabeçalhos ambíguos: o guard não sabe o que o backend lê do corpo, então o corpo é ilegível para os
        // patches (A1); o veredito do conjunto não encerra antes dos patches em enforce (P-E)
        bodyTried = true;
        bodyReadable = false;
        route = set.match(r.method(), t.rawSegments).route();
        if (route == null) return d;
        pathValuesOnly(t);
        return patches(t, new ArrayList<>(d.wouldDeny()));
      }
      ContractSet.Match m = set.match(r.method(), t.rawSegments);
      route = m.route();
      if (route == null) {
        if (m.pathKnown()) return verdict(set.mode, new Violation("method_not_allowed", 405, "method", ""), "unmatched");
        if (set.complete) return verdict(set.mode, new Violation("unknown_route", 404, "unknown_route", ""), "unmatched");
        if (!policy.options.patchesOnly) emit("unknown_route_seen", set, r.method(), "unknown_route", "");
        return Decision.allow(List.of());
      }
      // contrato off na rota desliga o contrato, não os patches: cada patch segue o próprio modo (P-E)
      Violation cv = route.mode == Mode.OFF ? pathValuesOnly(t) : check(t);
      List<Violation> would = new ArrayList<>();
      if (cv != null && policy.options.patchesOnly) cv = null;
      if (cv != null) {
        if (route.mode == Mode.ENFORCE) return verdict(Mode.ENFORCE, cv, route.key());
        emit("would_deny", set, route.key(), cv.type(), cv.path());
        would.add(cv);
      }
      return patches(t, would);
    }

    /**
     * Alvo ambíguo não casa rota, e o backend pode ler nele qualquer rota do mesmo método. Um patch ativo em
     * {@code enforce} do conjunto para esse método recusa (P-E); os demais ficam no veredito do conjunto já dado.
     */
    Decision ambiguousTarget(Decision d) {
      for (VirtualPatch p : policy.patches) {
        if (p.retired || p.mode != Mode.ENFORCE || !p.application.equals(set.application) || !p.release.equals(set.release)
            || !p.route.startsWith(r.method() + " ")) continue;
        return verdict(Mode.ENFORCE, p.violation(), p.route);
      }
      return d;
    }

    /** Cada patch da rota no próprio modo, depois do contrato, qualquer que seja o veredito dele. */
    Decision patches(Target t, List<Violation> would) {
      for (VirtualPatch p : policy.patches) {
        if (!p.appliesTo(set, route)) continue;
        // o corpo é lido para o patch mesmo quando o contrato parou antes (A1, ST-117); corpo que não se pôde
        // ler conta como acerto, para um patch em enforce nunca virar passagem livre
        boolean unreadable = p.readsBody() && !bodyForPatches();
        if (!unreadable && !p.hits(jsonBody, formPairs, t.query, pathValues)) continue;
        Violation pv = p.violation();
        if (p.mode == Mode.ENFORCE) return verdict(Mode.ENFORCE, pv, route.key());
        emit("would_deny", set, route.key(), pv.type(), pv.path());
        would.add(pv);
      }
      return Decision.allow(would);
    }

    Decision verdict(Mode mode, Violation v, String subject) {
      if (v == null || mode == Mode.OFF) return Decision.allow(List.of());
      if (policy.options.patchesOnly && !isPatch(v)) return Decision.allow(List.of());
      if (mode == Mode.MONITOR) {
        emit("would_deny", set, subject, v.type(), v.path());
        return Decision.allow(List.of(v));
      }
      emit("deny", set, subject, v.type(), v.path());
      return v.status() == 401 ? Decision.stepUp(v) : Decision.deny(v);
    }

    boolean isPatch(Violation v) { return v.reason().equals("virtual_patch") || v.reason().equals("step_up_required"); }

    void headers() {
      for (Map.Entry<String, String> h : r.headers()) {
        for (int k = 0; k < h.getValue().length(); k++) {
          char c = h.getValue().charAt(k);
          if ((c < 0x20 && c != '\t') || c == 0x7f) throw new AmbiguousInputException("header_control", "header");
        }
      }
      List<String> cl = r.header("content-length"), te = r.header("transfer-encoding");
      if (cl.size() > 1) throw new AmbiguousInputException("duplicate_content_length", "header:content-length");
      if (!cl.isEmpty() && !te.isEmpty()) throw new AmbiguousInputException("cl_and_te", "header:transfer-encoding");
      if (te.size() > 1 || (te.size() == 1 && !te.get(0).trim().equalsIgnoreCase("chunked"))) {
        throw new AmbiguousInputException("unsupported_transfer_encoding", "header:transfer-encoding");
      }
      if (cl.size() == 1) {
        String v = cl.get(0).trim();
        if (!v.matches("[0-9]{1,15}")) throw new AmbiguousInputException("content_length_mismatch", "header:content-length");
        if (r.bodyAvailable() && Long.parseLong(v) != r.body().length) {
          throw new AmbiguousInputException("content_length_mismatch", "header:content-length");
        }
      }
      List<String> ct = r.header("content-type");
      if (ct.size() > 1 || (ct.size() == 1 && ct.get(0).indexOf(',') >= 0)) {
        throw new AmbiguousInputException("multiple_content_type", "header:content-type");
      }
      List<String> ce = r.header("content-encoding");
      if (ce.size() > 1 || (ce.size() == 1 && ce.get(0).indexOf(',') >= 0)) {
        throw new AmbiguousInputException("nested_content_encoding", "header:content-encoding");
      }
      if (ce.size() == 1 && !ce.get(0).trim().equalsIgnoreCase("identity")) {
        throw new AmbiguousInputException("unsupported_content_encoding", "header:content-encoding");
      }
    }

    /** Só extrai os parâmetros de caminho, sem validar (rota com contrato off, P-E). */
    Violation pathValuesOnly(Target t) {
      for (int k = 0; k < route.segments.size(); k++) {
        String seg = route.segments.get(k);
        if (seg.startsWith("{")) pathValues.put(seg.substring(1, seg.length() - 1), t.segments.get(k));
      }
      return null;
    }

    private boolean bodyTried;
    private boolean bodyReadable = true;

    /**
     * Garante o corpo lido para os patches, independente de onde o contrato parou. {@code false} quando o corpo
     * não pôde ser lido: só cabeçalhos sem {@code Content-Length: 0} explícito, cabeçalhos ambíguos, JSON ambíguo
     * (chave repetida), formulário ambíguo, tipo desconhecido ou acima do limite da rota.
     */
    boolean bodyForPatches() {
      if (bodyTried) return bodyReadable;
      bodyTried = true;
      if (jsonBody != null || formPairs != null) return true;
      if (!r.bodyAvailable()) {
        List<String> cl = r.header("content-length"), te = r.header("transfer-encoding");
        // sem corpo visto, só um Content-Length: 0 explícito prova que não há corpo: sem Content-Length nem
        // Transfer-Encoding o HTTP/2 (e o Envoy sem with_request_body) ainda leva corpo (BAT-GATE-03)
        boolean empty = te.isEmpty() && cl.size() == 1 && cl.get(0).trim().equals("0");
        return bodyReadable = empty;
      }
      byte[] b = r.body();
      if (b.length == 0) return true;
      if (b.length > Math.max(route.maxBodyBytes, ContractCompiler.DEFAULT_MAX_BODY)) return bodyReadable = false;
      List<String> cts = r.header("content-type");
      String type = cts.size() == 1 ? cts.get(0).split(";", -1)[0].trim().toLowerCase(Locale.ROOT) : "";
      try {
        if (type.equals(ContractCompiler.JSON)) {
          jsonBody = StrictJson.parseBody(b, route.maxDepth);
          return true;
        }
        if (type.equals("application/x-www-form-urlencoded")) {
          formPairs = Target.form(b);
          return true;
        }
      } catch (AmbiguousInputException ex) {
        return bodyReadable = false;
      }
      return bodyReadable = false;
    }

    Violation check(Target t) {
      for (int k = 0; k < route.segments.size(); k++) {
        String seg = route.segments.get(k);
        if (!seg.startsWith("{")) continue;
        String name = seg.substring(1, seg.length() - 1);
        pathValues.put(name, t.segments.get(k));
        Violation v = route.pathParams.get(name).validateText(t.segments.get(k), "path:" + name);
        if (v != null) return v;
      }
      Violation q = params(t.query, route.query, "query:", "query");
      if (q != null) return q;
      return body();
    }

    /** Parâmetros de query ou formulário: repetição só quando declarado como array (BK-G20). */
    Violation params(List<Map.Entry<String, String>> pairs, Map<String, Schema> decl, String prefix, String unknownPath) {
      Map<String, List<String>> grouped = new LinkedHashMap<>();
      for (Map.Entry<String, String> p : pairs) {
        if (!decl.containsKey(p.getKey())) return Violation.contract("additional_field", unknownPath);
        grouped.computeIfAbsent(p.getKey(), k -> new ArrayList<>()).add(p.getValue());
      }
      for (Map.Entry<String, List<String>> g : grouped.entrySet()) {
        Schema s = decl.get(g.getKey());
        String path = prefix + g.getKey();
        if (s.kind == Schema.Kind.ARRAY) {
          if (s.maxItems != null && g.getValue().size() > s.maxItems) return Violation.contract("max_items", path);
          for (String v : g.getValue()) {
            Violation x = s.items.validateText(v, path);
            if (x != null) return x;
          }
        } else {
          if (g.getValue().size() > 1) return Violation.ambiguous("duplicate_parameter", path);
          Violation x = s.validateText(g.getValue().get(0), path);
          if (x != null) return x;
        }
      }
      return null;
    }

    Violation body() {
      if (!r.bodyAvailable()) return null;
      byte[] b = r.body();
      List<String> cts = r.header("content-type");
      if (route.contentType == null) {
        return b.length == 0 ? null : new Violation("unsupported_media_type", 415, "unexpected_body", "");
      }
      if (b.length > route.maxBodyBytes) return new Violation("body_too_large", 413, "max_body_bytes", "");
      if (cts.isEmpty()) {
        if (b.length == 0 && route.opaque) return null;
        return new Violation("unsupported_media_type", 415, "missing_content_type", "");
      }
      Violation ctv = mediaType(cts.get(0));
      if (ctv != null) return ctv;
      if (route.opaque) return null;
      if (route.contentType.equals(ContractCompiler.JSON)) {
        if (b.length == 0) return Violation.contract("missing_body", "/");
        Object v;
        try {
          v = StrictJson.parseBody(b, route.maxDepth);
        } catch (AmbiguousInputException ex) {
          return Violation.ambiguous(ex.type(), "/");
        }
        jsonBody = v;
        return route.body.validate(v, "/");
      }
      List<Map.Entry<String, String>> pairs;
      try {
        pairs = Target.form(b);
        formPairs = pairs;
      } catch (AmbiguousInputException ex) {
        return Violation.ambiguous(ex.type(), "/");
      }
      Schema s = route.body;
      if (s.maxFields != null && pairs.size() > s.maxFields) return Violation.contract("max_fields", "/");
      Map<String, Schema> decl = s.additionalAllowed ? null : s.properties;
      if (decl != null) {
        Violation x = params(pairs, decl, "/", "/");
        if (x != null) return x;
      }
      for (String req : s.required) {
        boolean present = pairs.stream().anyMatch(p -> p.getKey().equals(req));
        if (!present) return Violation.contract("required", "/" + req);
      }
      return null;
    }

    Violation mediaType(String header) {
      String[] parts = header.split(";", -1);
      String type = parts[0].trim().toLowerCase(Locale.ROOT);
      if (!type.equals(route.contentType)) return new Violation("unsupported_media_type", 415, "content_type", "");
      for (int k = 1; k < parts.length; k++) {
        String p = parts[k].trim().toLowerCase(Locale.ROOT);
        if (!p.equals("charset=utf-8") || route.opaque) return new Violation("unsupported_media_type", 415, "charset", "");
      }
      return null;
    }
  }
}
