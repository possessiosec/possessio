// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.Optional;

/**
 * Achado de segurança em formato neutro (BK-G82): referência (CWE, CVE, id do achado), local e, quando houver,
 * a requisição que o reproduz. Mensagens livres das ferramentas não são guardadas: são texto não confiável.
 */
public record Finding(String reference, String location, Optional<GuardRequest> evidence) {}
