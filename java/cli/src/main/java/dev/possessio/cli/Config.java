// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * {@code possessio.yaml}: respostas do wizard, perfil, layout e rotas com modo (BK-L26, BK-L32).
 * Nunca guarda segredos; chaves e senhas ficam no {@code .env} ou no cofre referenciado.
 */
public final class Config {
  /** Prazo máximo de {@code monitor}/{@code off} (BK-X4). */
  public static final int MAX_EXCEPTION_DAYS = 30;
  /** Prazo padrão de uma rota em adoção (BK-L13, BK-L33). */
  public static final int DEFAULT_EXCEPTION_DAYS = 14;

  /** Modo de uma rota (BK-X1). */
  public enum Mode {
    OFF, MONITOR, ENFORCE;

    public String id() { return name().toLowerCase(Locale.ROOT); }

    static Mode parse(String s) {
      for (Mode m : values()) if (m.id().equals(s)) return m;
      throw new ConfigException("unknown mode '" + s + "' (expected off, monitor or enforce)");
    }
  }

  /** Política de provas por rota (BK-E23). */
  public static final Set<String> POLICIES = Set.of("dpop", "dpop+device", "dpop+device+mtls", "dbsc", "dbsc-or-dpop");

  /** Configuração inválida. */
  public static final class ConfigException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public ConfigException(String message) { super(message); }
  }

  /** Uma rota protegida. */
  public record Route(String host, String path, String upstream, String policy, Mode declaredMode,
                      Optional<String> owner, Optional<LocalDate> expires, boolean expiredAtLoad) {

    /** Lê e valida; {@code today} serve para o limite de 30 dias de uma exceção. */
    public static Route fromMap(Map<String, Object> m, LocalDate today) {
      String host = str(m, "host").orElseThrow(() -> new ConfigException("route without host"));
      String path = str(m, "path").orElse("/");
      if (!path.startsWith("/")) throw new ConfigException("route " + host + ": path must start with /");
      String upstream = str(m, "upstream").orElse("");
      String policy = str(m, "policy").orElse("dpop");
      if (!POLICIES.contains(policy)) throw new ConfigException("route " + host + path + ": unknown policy " + policy);
      Mode mode = str(m, "mode").map(Mode::parse).orElse(Mode.ENFORCE);
      Optional<String> owner = str(m, "owner").filter(s -> !s.isBlank());
      Optional<LocalDate> expires;
      try {
        expires = str(m, "expires").map(LocalDate::parse);
      } catch (DateTimeParseException e) {
        throw new ConfigException("route " + host + path + ": expires must be YYYY-MM-DD");
      }
      if (mode != Mode.ENFORCE) {
        String where = "route " + host + path + " in " + mode.id();
        if (owner.isEmpty()) throw new ConfigException(where + " needs an owner (BK-X4)");
        if (expires.isEmpty()) throw new ConfigException(where + " needs an expiry date (BK-X4)");
        if (ChronoUnit.DAYS.between(today, expires.get()) > MAX_EXCEPTION_DAYS) {
          throw new ConfigException(where + " expires more than " + MAX_EXCEPTION_DAYS + " days ahead (BK-X4)");
        }
      }
      boolean expired = mode != Mode.ENFORCE && expires.get().isBefore(today);
      return new Route(host, path, upstream, policy, mode, owner, expires, expired);
    }

    /** Modo efetivo na data da leitura: exceção vencida vira {@code enforce} (BK-X4). */
    public Mode mode() {
      return expiredAtLoad ? Mode.ENFORCE : declaredMode;
    }

    /** Modo efetivo na data dada. */
    public Mode mode(LocalDate today) {
      return expired(today) ? Mode.ENFORCE : declaredMode;
    }

    public boolean expired(LocalDate today) {
      return declaredMode != Mode.ENFORCE && expires.isPresent() && expires.get().isBefore(today);
    }

    public long daysToExpiry(LocalDate today) {
      return expires.map(e -> ChronoUnit.DAYS.between(today, e)).orElse(Long.MAX_VALUE);
    }

    public Map<String, Object> toMap() {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("host", host);
      m.put("path", path);
      if (!upstream.isEmpty()) m.put("upstream", upstream);
      m.put("policy", policy);
      m.put("mode", declaredMode.id());
      owner.ifPresent(o -> m.put("owner", o));
      expires.ifPresent(e -> m.put("expires", e.toString()));
      return m;
    }
  }

  private final Map<String, Object> raw;
  private final List<Route> routes;

  private Config(Map<String, Object> raw, List<Route> routes) {
    this.raw = raw;
    this.routes = List.copyOf(routes);
  }

  public static Config fromMap(Map<String, Object> raw, LocalDate today) {
    List<Route> routes = new ArrayList<>();
    for (Map<String, Object> r : maps(raw.get("routes"), "routes")) routes.add(Route.fromMap(r, today));
    return new Config(raw, routes);
  }

  public static Config load(Path file, LocalDate today) throws IOException {
    return fromMap(Yaml.parseMap(Files.readString(file, StandardCharsets.UTF_8)), today);
  }

  public Map<String, Object> raw() { return raw; }

  public List<Route> routes() { return routes; }

  public String profile() { return str(raw, "profile").orElse("lab"); }

  public String layout() { return str(raw, "layout").orElse("l1"); }

  /** Hosts que o operador listou: o único alvo permitido para sondas e descoberta (BK-L22). */
  public Set<String> declaredHosts() {
    Set<String> hosts = new java.util.LinkedHashSet<>();
    for (Route r : routes) hosts.add(r.host().toLowerCase(Locale.ROOT));
    Object probe = raw.get("probe");
    if (probe instanceof Map<?, ?> p && p.get("hosts") instanceof List<?> l) {
      for (Object o : l) hosts.add(String.valueOf(o).toLowerCase(Locale.ROOT));
    }
    return hosts;
  }

  /** Submapa opcional. */
  public Map<String, Object> section(String key) { return section(raw, key); }

  /** Submapa opcional de um mapa qualquer. */
  @SuppressWarnings("unchecked")
  static Map<String, Object> section(Map<String, Object> raw, String key) {
    Object o = raw.get(key);
    if (o == null) return Map.of();
    if (!(o instanceof Map)) throw new ConfigException(key + " must be a map");
    return (Map<String, Object>) o;
  }

  static Optional<String> str(Map<String, Object> m, String key) {
    Object o = m.get(key);
    if (o == null) return Optional.empty();
    if (o instanceof Map || o instanceof List) throw new ConfigException(key + " must be a scalar");
    return Optional.of(o.toString());
  }

  @SuppressWarnings("unchecked")
  static List<Map<String, Object>> maps(Object o, String what) {
    if (o == null) return List.of();
    if (!(o instanceof List<?> l)) throw new ConfigException(what + " must be a list");
    List<Map<String, Object>> out = new ArrayList<>();
    for (Object e : l) {
      if (!(e instanceof Map)) throw new ConfigException(what + " entries must be maps");
      out.add((Map<String, Object>) e);
    }
    return out;
  }
}
