// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

/**
 * Evento de telemetria e auditoria. Só identificadores, tipos e caminhos declarados; nunca valores (BK-G92).
 *
 * @param kind {@code deny}, {@code would_deny}, {@code unknown_route_seen}, {@code latency_budget_exceeded},
 *     {@code patch_*}, {@code promotion_*}, {@code incident}, ...
 * @param subject aplicação, rota ou patch a que o evento se refere
 * @param detail tipo da violação ou da mudança
 * @param path caminho do campo, quando houver
 */
public record GuardEvent(String kind, String application, String release, String subject, String detail, String path) {}
