// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Pacote de patch virtual verificado, formato {@code possessio-vpatch/1}
 * (spec/suite/edge-vulnerability-response.md): regras Coraza emergenciais que só apertam, enquanto o
 * patch do binário de borda não sai (BK-EX51..EX59). {@link #raw()} são os bytes do envelope assinado,
 * entregues ao WAF como chegaram.
 */
public record VirtualPatch(
    String id,
    long serial,
    String keyId,
    Instant issuedAt,
    Instant expiresAt,
    List<String> cves,
    List<String> components,
    Optional<Version> fixedIn,
    Canary canary,
    List<String> rules,
    List<Integer> ruleIds,
    String payloadDigest,
    byte[] raw) {
  public static final String FORMAT = "possessio-vpatch/1";

  /** Motivos estáveis de recusa; o mesmo texto sai do Go (go/waf/vpatch). */
  public static final String TOO_LARGE = "vpatch.TOO_LARGE";
  public static final String MALFORMED = "vpatch.MALFORMED";
  public static final String FORMAT_REASON = "vpatch.FORMAT";
  public static final String KEY_UNKNOWN = "vpatch.KEY_UNKNOWN";
  public static final String SIGNATURE = "vpatch.SIGNATURE";
  public static final String FIELDS = "vpatch.FIELDS";
  public static final String LIFETIME = "vpatch.LIFETIME";
  public static final String NOT_YET_VALID = "vpatch.NOT_YET_VALID";
  public static final String EXPIRED = "vpatch.EXPIRED";
  public static final String ROLLBACK = "vpatch.ROLLBACK";
  public static final String SERIAL_CONFLICT = "vpatch.SERIAL_CONFLICT";
  public static final String TOO_MANY_RULES = "vpatch.TOO_MANY_RULES";
  public static final String RULE_TOO_LARGE = "vpatch.RULE_TOO_LARGE";
  public static final String RULE_SYNTAX = "vpatch.RULE_SYNTAX";
  public static final String FORBIDDEN_DIRECTIVE = "vpatch.FORBIDDEN_DIRECTIVE";
  public static final String FORBIDDEN_OPERATOR = "vpatch.FORBIDDEN_OPERATOR";
  public static final String FORBIDDEN_ACTION = "vpatch.FORBIDDEN_ACTION";
  public static final String ID_RANGE = "vpatch.ID_RANGE";
  public static final String PHASE = "vpatch.PHASE";
  public static final String DISRUPTIVE = "vpatch.DISRUPTIVE";
  public static final String STATUS = "vpatch.STATUS";
  public static final String CHAIN = "vpatch.CHAIN";
  public static final String DUPLICATE_ID = "vpatch.DUPLICATE_ID";

  public static final List<String> REASONS =
      List.of(TOO_LARGE, MALFORMED, FORMAT_REASON, KEY_UNKNOWN, SIGNATURE, FIELDS, LIFETIME,
          NOT_YET_VALID, EXPIRED, ROLLBACK, SERIAL_CONFLICT, TOO_MANY_RULES, RULE_TOO_LARGE, RULE_SYNTAX,
          FORBIDDEN_DIRECTIVE, FORBIDDEN_OPERATOR, FORBIDDEN_ACTION, ID_RANGE, PHASE, DISRUPTIVE,
          STATUS, CHAIN, DUPLICATE_ID);

  /** Modo do patch no WAF: {@code monitor} só registra, {@code enforce} bloqueia (BK-EX59). */
  public enum Mode {
    MONITOR,
    ENFORCE
  }

  /**
   * O último pacote aceito para um id: o serial e o SHA-256 do payload, em hex. Serial zero é id nunca
   * visto.
   */
  public record Last(long serial, String payloadDigest) {
    public static final Last NONE = new Last(0, "");

    public Last {
      Objects.requireNonNull(payloadDigest, "payloadDigest");
    }
  }

  /** Canário: monitor por pelo menos {@code monitorMinutes} e falso positivo até a cota. */
  public record Canary(int monitorMinutes, double maxFalsePositiveRate) {}

  /** Recusa com motivo estável; a mensagem nunca traz o texto das regras. */
  public static final class Refused extends Exception {
    private static final long serialVersionUID = 1L;
    private final String reason;

    public Refused(String reason, String detail) {
      super(reason + ": " + detail);
      this.reason = reason;
    }

    public String reason() {
      return reason;
    }
  }

  public VirtualPatch {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(fixedIn, "fixedIn");
    Objects.requireNonNull(payloadDigest, "payloadDigest");
    cves = List.copyOf(cves);
    components = List.copyOf(components);
    rules = List.copyOf(rules);
    ruleIds = List.copyOf(ruleIds);
    raw = raw.clone();
  }

  @Override
  public byte[] raw() {
    return raw.clone();
  }

  /** Mesmo id e serial; bytes comparados por valor. */
  @Override
  public boolean equals(Object o) {
    return o instanceof VirtualPatch p && p.id.equals(id) && p.serial == serial
        && java.util.Arrays.equals(p.raw, raw);
  }

  @Override
  public int hashCode() {
    return Objects.hash(id, serial);
  }

  @Override
  public String toString() {
    return "VirtualPatch[" + id + "#" + serial + "]";
  }
}
