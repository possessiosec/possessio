// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Amostra de tráfego para aprendizado, já sem valores (BK-G92): por campo de texto, só o tamanho em pontos de
 * código e os formatos que o valor satisfaz. Traz o que o BK-G61 precisa para excluir: recusada, desviada,
 * lista de exceção, incidente aberto, release assinada, idade da identidade.
 */
public final class Sample {
  /** Forma de um valor de texto: tamanho e formatos satisfeitos. */
  public record Shape(int length, Set<String> formats) {}

  final String id, identity, device, source, release, route;
  final Instant at;
  final int identityAgeDays;
  final boolean refused, diverted, exceptionList, openIncident, signedRelease;
  final Map<String, Shape> fields;

  private Sample(Builder b) {
    id = b.id; identity = b.identity; device = b.device; source = b.source; release = b.release; route = b.route;
    at = b.at; identityAgeDays = b.ageDays; refused = b.refused; diverted = b.diverted; exceptionList = b.exception;
    openIncident = b.incident; signedRelease = b.signed; fields = Collections.unmodifiableMap(new LinkedHashMap<>(b.fields));
  }

  public static Builder builder(String id, String identity, String route, String release, Instant at) {
    return new Builder(id, identity, route, release, at);
  }

  public static final class Builder {
    private final String id, identity, route, release;
    private final Instant at;
    private String device, source;
    private int ageDays = 365;
    private boolean refused, diverted, exception, incident, signed = true;
    private final Map<String, Shape> fields = new LinkedHashMap<>();

    private Builder(String id, String identity, String route, String release, Instant at) {
      this.id = id; this.identity = identity; this.route = route; this.release = release; this.at = at;
      this.device = "dev:" + identity; this.source = "src:" + identity;
    }

    public Builder field(String pointer, int length, String... formats) { fields.put(pointer, new Shape(length, Set.of(formats))); return this; }

    public Builder device(String d) { device = d; return this; }

    public Builder source(String s) { source = s; return this; }

    public Builder identityAgeDays(int d) { ageDays = d; return this; }

    public Builder refused() { refused = true; return this; }

    public Builder diverted() { diverted = true; return this; }

    public Builder exceptionList() { exception = true; return this; }

    public Builder openIncident() { incident = true; return this; }

    public Builder unsignedRelease() { signed = false; return this; }

    public Sample build() { return new Sample(this); }
  }
}
