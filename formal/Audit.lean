-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import Lean
/-!
Lista os axiomas de que cada teorema da biblioteca depende. Esperado: só `propext`, `Classical.choice` e
`Quot.sound` (ou nenhum).

A lista sai do ambiente do Lean, não de uma relação mantida à mão: entra todo teorema declarado num módulo
`PossessioFormal.*`, fora os que o próprio Lean gera para estruturas e definições (`injEq`, `sizeOf_spec`,
equações, princípios de indução, congruências). `check.ts` compara a contagem com a de declarações `theorem` nos fontes e falha se diferirem, de
modo que um teorema novo não escapa da auditoria.
-/
open Lean Elab Command

private def generatedByLean (n : Name) : Bool :=
  n.isInternal ||
  match n with
  | .str _ s => s == "injEq" || s == "inj" || s == "sizeOf_spec" || s.startsWith "eq_" || s == "eq_def" ||
      s.startsWith "match_" || s.startsWith "_" || s == "ofNat_ctorIdx" || s == "induct_unfolding" ||
      s == "induct" || s == "congr_simp" || s.startsWith "congr_eq_"
  | _ => true

run_cmd do
  let env ← getEnv
  let mut names : Array Name := #[]
  for (n, ci) in env.constants.toList do
    if let .thmInfo _ := ci then
      if generatedByLean n then continue
      match env.getModuleIdxFor? n with
      | some idx =>
        let m := env.header.moduleNames[idx.toNat]!
        if m.getRoot == `PossessioFormal then names := names.push n
      | none => pure ()
  for n in names.qsort (fun a b => a.toString < b.toString) do
    let axs ← collectAxioms n
    if axs.isEmpty then
      IO.println s!"'{n}' does not depend on any axioms"
    else
      let sorted := (axs.qsort (fun a b => a.toString < b.toString)).toList
      let l := ", ".intercalate (sorted.map (fun a => a.toString))
      IO.println s!"'{n}' depends on axioms: [{l}]"
