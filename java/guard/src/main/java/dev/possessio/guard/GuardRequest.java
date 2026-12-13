// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Requisição como o proxy a recebeu: método, alvo cru (caminho e query, sem normalizar), cabeçalhos na ordem e
 * com repetições, e o corpo em bytes (vazio quando o adaptador não tem acesso ao corpo). O guard só lê; o que
 * vai para o backend são estes mesmos bytes (BK-G21).
 */
public final class GuardRequest {
  private final String method;
  private final String target;
  private final List<Map.Entry<String, String>> headers;
  private final byte[] body;
  private final boolean failOnBodyRead;
  private final boolean bodyAvailable;

  private GuardRequest(Builder b) {
    method = Objects.requireNonNull(b.method);
    target = Objects.requireNonNull(b.target);
    headers = List.copyOf(b.headers);
    body = b.body;
    failOnBodyRead = b.failOnBodyRead;
    bodyAvailable = b.bodyAvailable;
  }

  /**
   * {@code false} quando o adaptador não tem acesso ao corpo (só {@code ext_authz}); aí o guard aplica só
   * cabeçalhos, caminho, query e tamanho declarado, e o {@code doctor} avisa (S-0014, consequências).
   */
  public boolean bodyAvailable() { return bodyAvailable; }

  public static Builder builder(String method, String target) { return new Builder(method, target); }

  public String method() { return method; }

  /** Alvo cru da requisição ({@code /a/b?x=1}), como chegou. */
  public String target() { return target; }

  public List<Map.Entry<String, String>> headers() { return headers; }

  /** Todos os valores do cabeçalho, sem diferença de caixa no nome, na ordem em que chegaram. */
  public List<String> header(String name) {
    List<String> out = new ArrayList<>();
    for (Map.Entry<String, String> e : headers) if (e.getKey().equalsIgnoreCase(name)) out.add(e.getValue());
    return out;
  }

  /** Corpo original. O array é o mesmo que o backend recebe; o guard nunca o altera. */
  public byte[] body() {
    if (failOnBodyRead) throw new IllegalStateException("corpo indisponível");
    return body;
  }

  @Override
  public String toString() { return "GuardRequest[" + method + ", " + body.length + " bytes]"; }

  public static final class Builder {
    private final String method;
    private final String target;
    private final List<Map.Entry<String, String>> headers = new ArrayList<>();
    private byte[] body = new byte[0];
    private boolean failOnBodyRead;
    private boolean bodyAvailable = true;

    private Builder(String method, String target) {
      this.method = method.toUpperCase(Locale.ROOT);
      this.target = target;
    }

    public Builder header(String name, String value) {
      headers.add(new AbstractMap.SimpleImmutableEntry<>(name, value));
      return this;
    }

    public Builder body(byte[] b) { body = Objects.requireNonNull(b); return this; }

    public Builder body(String s) { return body(s.getBytes(StandardCharsets.UTF_8)); }

    /** Adaptador sem acesso ao corpo: as regras de corpo não se aplicam e o corpo fica vazio. */
    public Builder headersOnly() { bodyAvailable = false; body = new byte[0]; return this; }

    /** Só para testes de falha fechada: ler o corpo lança exceção. */
    Builder failOnBodyRead() { failOnBodyRead = true; return this; }

    public GuardRequest build() { return new GuardRequest(this); }
  }
}
