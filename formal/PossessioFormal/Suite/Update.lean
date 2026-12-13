-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Atualização contínua: rollback só para versões boas, nunca downgrade (S-0012, BK-U41, BK-U42)

O orquestrador guarda as 3 últimas versões boas (N, N-1, N-2). Versão com CVE crítica sai da lista.
Rollback só vai para uma versão da lista, diferente da atual e sem CVE; se não houver, segura.
-/
namespace PossessioFormal.Suite

/-- Promove uma versão boa: entra na frente e a lista fica com no máximo 3. -/
def promote (good : List Nat) (v : Nat) : List Nat := (v :: good).take 3

/-- CVE crítica publicada para v: v sai da lista de boas. -/
def markCritical (good : List Nat) (v : Nat) : List Nat := good.filter (· ≠ v)

def rollbackTarget (good : List Nat) (current : Nat) (critical : Nat → Bool) : Option Nat :=
  (good.filter (fun v => v ≠ current && !critical v)).head?

theorem good_list_at_most_three (good : List Nat) (v : Nat) : (promote good v).length ≤ 3 := by
  simp [promote]
  omega

theorem rollback_target_is_good {good : List Nat} {current t : Nat} {critical : Nat → Bool}
    (h : rollbackTarget good current critical = some t) : t ∈ good ∧ t ≠ current ∧ critical t = false := by
  unfold rollbackTarget at h
  have hm : t ∈ good.filter (fun v => v ≠ current && !critical v) := List.mem_of_mem_head? h
  simp only [List.mem_filter, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hm
  exact ⟨hm.1, hm.2.1, hm.2.2⟩

theorem critical_version_never_target (good : List Nat) (v current : Nat) (critical : Nat → Bool) :
    rollbackTarget (markCritical good v) current critical ≠ some v := by
  intro h
  have := (rollback_target_is_good h).1
  simp [markCritical] at this

/-- Sem candidata, o rollback não inventa versão: o stack segura e chama alguém. -/
theorem no_candidate_holds {good : List Nat} {current : Nat} {critical : Nat → Bool}
    (h : ∀ v ∈ good, v = current ∨ critical v = true) : rollbackTarget good current critical = none := by
  unfold rollbackTarget
  rw [List.head?_eq_none_iff, List.filter_eq_nil_iff]
  intro v hv
  rcases h v hv with e | e <;> simp [e]

/-- Nunca abaixo de N-2: o alvo está entre as 3 versões mantidas pela promoção. -/
theorem rollback_within_last_three {good : List Nat} {v current t : Nat} {critical : Nat → Bool}
    (h : rollbackTarget (promote good v) current critical = some t) : t ∈ (v :: good).take 3 := by
  exact (rollback_target_is_good h).1

end PossessioFormal.Suite
