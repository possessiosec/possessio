// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.List;

/** O que o guard aplica: contratos de uma release, patches virtuais e opções. Imutável. */
public final class Policy {
  final ContractSet contracts;
  final List<VirtualPatch> patches;
  final GuardOptions options;

  private Policy(ContractSet contracts, List<VirtualPatch> patches, GuardOptions options) {
    this.contracts = java.util.Objects.requireNonNull(contracts);
    this.patches = List.copyOf(patches);
    this.options = options;
  }

  public static Policy of(ContractSet c) { return new Policy(c, List.of(), GuardOptions.defaults()); }

  public static Policy of(ContractSet c, GuardOptions o) { return new Policy(c, List.of(), o); }

  public static Policy of(ContractSet c, List<VirtualPatch> patches) { return new Policy(c, patches, GuardOptions.defaults()); }

  public ContractSet contracts() { return contracts; }

  public List<VirtualPatch> patches() { return patches; }

  public Policy withPatches(List<VirtualPatch> p) { return new Policy(contracts, p, options); }

  public Policy withContracts(ContractSet c) { return new Policy(c, patches, options); }

  Policy withOptions(GuardOptions o) { return new Policy(contracts, patches, o); }
}
