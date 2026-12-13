// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.mode;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Modo configurado de uma rota, com dono e prazo (BK-X1, BK-X4, S-0003). {@code monitor} e {@code off}
 * precisam de dono e de prazo de no máximo 30 dias desde {@code setAt}; vencido, vale {@code enforce}.
 * Modelo: {@code formal/PossessioFormal/Suite/Gate.lean} ({@code configValid}, {@code effectiveMode}).
 */
public final class RouteMode {
  /** Prazo máximo de {@code monitor} e {@code off} (BK-X4). */
  public static final Duration MAX_RELAX = Duration.ofDays(30);

  /** Alarme antes do vencimento (BK-X4): 7 dias, 1 dia, vencido. */
  public enum Alarm { EXPIRES_IN_7_DAYS, EXPIRES_IN_1_DAY, EXPIRED }

  /** Configuração de modo inválida; {@link #code()} é o motivo {@code config.<code>}. */
  public static final class InvalidModeException extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;
    private final String code;

    public InvalidModeException(String code, String message) {
      super(message);
      this.code = code;
    }

    public String code() { return code; }
  }

  private final Mode mode; // null = sem configuração
  private final String owner;
  private final Instant setAt;
  private final Instant expiresAt;

  private RouteMode(Mode mode, String owner, Instant setAt, Instant expiresAt) {
    this.mode = mode;
    this.owner = owner;
    this.setAt = setAt;
    this.expiresAt = expiresAt;
  }

  /** Rota sem configuração de modo: {@code enforce}. */
  public static RouteMode unconfigured() { return new RouteMode(null, null, null, null); }

  /** Valida e cria. {@code owner}, {@code setAt} e {@code expiresAt} só são exigidos fora de {@code enforce}. */
  public static RouteMode of(Mode mode, String owner, Instant setAt, Instant expiresAt) {
    if (mode == null || mode == Mode.ENFORCE) return new RouteMode(mode, owner, setAt, expiresAt);
    if (owner == null || owner.isBlank()) throw new InvalidModeException("MODE_OWNER", mode.wire() + " sem dono");
    if (setAt == null || expiresAt == null) throw new InvalidModeException("MODE_EXPIRY", mode.wire() + " sem prazo");
    if (expiresAt.isAfter(setAt.plus(MAX_RELAX))) throw new InvalidModeException("MODE_EXPIRY", mode.wire() + " com prazo acima de 30 dias");
    return new RouteMode(mode, owner, setAt, expiresAt);
  }

  /** Modo efetivo agora: sem configuração ou vencido, {@code enforce}. */
  public Mode effective(Instant now) {
    if (mode == null || mode == Mode.ENFORCE) return Mode.ENFORCE;
    return now.isBefore(expiresAt) ? mode : Mode.ENFORCE;
  }

  /** Alarme devido agora, se houver. */
  public Optional<Alarm> alarm(Instant now) {
    if (mode == null || mode == Mode.ENFORCE) return Optional.empty();
    if (!now.isBefore(expiresAt)) return Optional.of(Alarm.EXPIRED);
    if (!now.isBefore(expiresAt.minus(Duration.ofDays(1)))) return Optional.of(Alarm.EXPIRES_IN_1_DAY);
    if (!now.isBefore(expiresAt.minus(Duration.ofDays(7)))) return Optional.of(Alarm.EXPIRES_IN_7_DAYS);
    return Optional.empty();
  }

  /** Modo como configurado ({@code null} se não configurado). */
  public Mode configured() { return mode; }

  public Optional<String> owner() { return Optional.ofNullable(owner); }

  public Optional<Instant> expiresAt() { return Optional.ofNullable(expiresAt); }

  @Override
  public String toString() {
    return mode == null ? "enforce(padrão)" : mode.wire() + (expiresAt == null ? "" : " até " + expiresAt + " dono " + owner);
  }
}
