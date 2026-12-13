// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * As últimas três versões boas (N, N-1, N-2) com seus locks (BK-U41). Rollback só vai para uma
 * delas; versão com CVE crítica sai da lista na hora e não volta (BK-U42).
 */
public final class GoodVersions {
  public static final int KEEP = 3;

  private final List<Lock> good = new ArrayList<>();
  private final java.util.Set<Version> revoked = new java.util.HashSet<>();

  public GoodVersions(Lock running) {
    good.add(running);
  }

  /** Registra uma promoção bem-sucedida; a mais antiga além de N-2 sai. */
  public void add(Lock lock) {
    if (revoked.contains(lock.version()))
      throw new IllegalArgumentException("versão revogada não volta à lista: " + lock.version());
    good.removeIf(l -> l.version().equals(lock.version()));
    good.add(lock);
    good.sort(Comparator.comparing(Lock::version).reversed());
    while (good.size() > KEEP) good.remove(good.size() - 1);
  }

  /** Remove uma versão que deixou de ser boa (falhou na observação). */
  public void remove(Version v) {
    good.removeIf(l -> l.version().equals(v));
  }

  /** CVE crítica publicada: a versão sai e fica proibida como alvo de rollback (BK-U42). */
  public boolean revoke(Version v) {
    revoked.add(v);
    return good.removeIf(l -> l.version().equals(v));
  }

  public boolean contains(Version v) {
    return good.stream().anyMatch(l -> l.version().equals(v));
  }

  public List<Version> versions() {
    return good.stream().map(Lock::version).toList();
  }

  public Optional<Lock> get(Version v) {
    return good.stream().filter(l -> l.version().equals(v)).findFirst();
  }

  /** A versão boa mais nova abaixo de {@code from}; vazio quando nenhuma se qualifica. */
  public Optional<Lock> rollbackTarget(Version from) {
    return good.stream().filter(l -> from.isAfter(l.version())).findFirst();
  }

  /** N-1 em relação a {@code running}, para a checagem de migração. */
  public Optional<Lock> previous(Version running) {
    return rollbackTarget(running);
  }
}
