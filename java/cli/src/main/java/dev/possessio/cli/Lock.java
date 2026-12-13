// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * {@code possessio.lock} (BK-L42): cada componente com versão, digest, identidade do assinante,
 * digest do SBOM e hora da verificação. Manifestos gerados só referenciam estes digests.
 */
public final class Lock {
  static final Pattern DIGEST = Pattern.compile("sha256:[0-9a-f]{64}");

  /** Lock inválido ou incompleto. */
  public static final class LockException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    LockException(String message) { super(message); }
  }

  /** Um componente fixado. */
  public record Component(String name, String image, String version, String digest, String signer,
                          String sbomDigest, String verifiedAt) {
    /** Referência imutável {@code image@sha256:...}. */
    public String reference() { return image + "@" + digest; }
  }

  private final long version;
  private final List<Component> components;
  private final Optional<Long> indexVersion;

  private Lock(long version, List<Component> components, Optional<Long> indexVersion) {
    this.version = version;
    this.components = List.copyOf(components);
    this.indexVersion = indexVersion;
  }

  public static Lock parse(String text) {
    Map<String, Object> m;
    try {
      m = Yaml.parseMap(text);
    } catch (Yaml.YamlException e) {
      throw new LockException("possessio.lock: " + e.getMessage());
    }
    if (!Long.valueOf(1).equals(m.get("version"))) throw new LockException("possessio.lock: unsupported version");
    List<Component> out = new ArrayList<>();
    for (Map<String, Object> c : Config.maps(m.get("components"), "components")) {
      String name = req(c, "name", "?");
      String digest = req(c, "digest", name);
      if (!DIGEST.matcher(digest).matches()) throw new LockException("possessio.lock: " + name + " has a malformed digest");
      String sbom = req(c, "sbom_digest", name);
      if (!DIGEST.matcher(sbom).matches()) throw new LockException("possessio.lock: " + name + " has a malformed SBOM digest");
      String image = req(c, "image", name);
      if (image.contains("@") || image.matches(".*:[^/]+$")) throw new LockException("possessio.lock: " + name + " image must not carry a tag or digest");
      out.add(new Component(name, image, req(c, "version", name), digest, req(c, "signer", name), sbom, req(c, "verified_at", name)));
    }
    Optional<Long> idx = Optional.empty();
    if (m.get("index") instanceof Map<?, ?> i && i.get("version") instanceof Long v) idx = Optional.of(v);
    return new Lock(1, out, idx);
  }

  private static String req(Map<String, Object> c, String key, String name) {
    Object v = c.get(key);
    if (v == null || v.toString().isBlank()) throw new LockException("possessio.lock: " + name + " is missing " + key);
    return v.toString();
  }

  public long version() { return version; }

  public List<Component> components() { return components; }

  /** Versão do índice de releases usado na última resolução (BK-L44). */
  public Optional<Long> indexVersion() { return indexVersion; }

  public Optional<Component> find(String name) {
    return components.stream().filter(c -> c.name().equals(name)).findFirst();
  }

  public Component require(String name) {
    return find(name).orElseThrow(() -> new LockException("possessio.lock has no component " + name));
  }
}
