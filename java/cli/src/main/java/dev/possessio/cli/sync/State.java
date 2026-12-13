// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import dev.possessio.cli.sync.Schema.Policy;
import dev.possessio.cli.sync.Schema.Trust;
import dev.possessio.server.Json;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Último bundle aplicado; antes do primeiro, a configuração local do gate como versão 0. */
public record State(long version, String digest, Policy policy, Trust trust) {
  /** Lê {@code {"version","digest","policy"}} e, opcionais, {@code crl}, {@code deviceCa}, {@code jwks}. */
  public static State fromJson(Map<String, Object> m) {
    if (!Schema.only(m, Set.of("version", "digest", "policy", "crl", "deviceCa", "jwks"))) throw new Schema.SchemaException(true);
    long v = Schema.integer(m, "version", 0);
    String d = Schema.str(m, "digest", null, true);
    return new State(v, d, Schema.policy(m.get("policy")), Schema.trust(m));
  }

  /** Estado versão 0 a partir de possessio-gate.json: as rotas e, se embutido, o JWKS do IdP. */
  public static State baseline(String gateConfigText) {
    Map<String, Object> root = Json.parseObject(gateConfigText);
    Object routes = root.get("routes") instanceof List<?> l ? l : List.of();
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("version", 0L);
    m.put("digest", "");
    m.put("policy", Map.of("antiDowngrade", true, "routes", routes));
    Map<String, Object> tok = Schema.obj(root.get("token"));
    Map<String, Object> jwks = tok == null ? null : Schema.obj(tok.get("jwks"));
    if (jwks != null && jwks.get("keys") instanceof List<?> ks && !ks.isEmpty()) m.put("jwks", Map.of("keys", ks));
    return fromJson(m);
  }
}
