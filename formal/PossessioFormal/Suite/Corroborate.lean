-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Aprendizado corroborado do modelo positivo e retirada de fonte (S-0071, BK-PM20..PM24)

`go/waf/positive/corroborate.go`: cada fonte ensina um modelo próprio; um item (nome de parâmetro, classe de
caractere, tipo de mídia) entra em vigor quando pelo menos `k` fontes não retiradas o mostraram. Um limite (tamanho
máximo, número de campos) é o `k`-ésimo maior entre as fontes: o limite em vigor é pelo menos `b` exatamente quando
pelo menos `k` fontes mostraram um valor de pelo menos `b`, então o limite é o mesmo predicado com
`shows s := b ≤ val s` (`boundAtLeast`).

O modelo diz três coisas: retirar fontes nunca alarga o que está em vigor; a retirada é o modelo aprendido sem as
fontes retiradas; e menos de `k` fontes agindo juntas não põem em vigor nada que nenhuma outra fonte mostrou.
Ele não diz que as fontes são independentes: quem controla `k` fontes ensina o que quiser (ST-1101).
-/
namespace PossessioFormal.Suite.Corroborate

/-- Quantas fontes da lista satisfazem `p`. Cada posição da lista é uma fonte. -/
def count {α : Type} (p : α → Bool) : List α → Nat
  | [] => 0
  | s :: rest => (if p s then 1 else 0) + count p rest

/-- O item está em vigor: pelo menos `k` fontes não retiradas o mostraram. -/
def inForce {α : Type} (k : Nat) (srcs : List α) (shows retracted : α → Bool) : Prop :=
  k ≤ count (fun s => shows s && !retracted s) srcs

/-- O limite em vigor é pelo menos `b`. -/
def boundAtLeast {α : Type} (k : Nat) (srcs : List α) (val : α → Nat) (retracted : α → Bool) (b : Nat) : Prop :=
  inForce k srcs (fun s => decide (b ≤ val s)) retracted

theorem count_mono_mem {α : Type} (p q : α → Bool) (srcs : List α) (h : ∀ s, s ∈ srcs → p s = true → q s = true) :
    count p srcs ≤ count q srcs := by
  induction srcs with
  | nil => simp [count]
  | cons s rest ih =>
    have ih' := ih (fun x hx => h x (List.mem_cons_of_mem s hx))
    simp only [count]
    by_cases hp : p s = true
    · have hq := h s List.mem_cons_self hp
      simp [hp, hq]; exact ih'
    · have hz : (if p s = true then 1 else 0) = 0 := by simp [hp]
      rw [hz]; split <;> omega

theorem count_mono {α : Type} (p q : α → Bool) (srcs : List α) (h : ∀ s, p s = true → q s = true) :
    count p srcs ≤ count q srcs :=
  count_mono_mem p q srcs (fun s _ => h s)

theorem count_none {α : Type} (srcs : List α) : count (fun _ : α => false) srcs = 0 := by
  induction srcs with
  | nil => simp [count]
  | cons _ _ ih => simpa [count] using ih

/-- BK-PM24: retirar mais fontes nunca põe um item em vigor. O que vale depois da retirada já valia antes. -/
theorem retraction_only_narrows {α : Type} (k : Nat) (srcs : List α) (shows r₁ r₂ : α → Bool)
    (hmore : ∀ s, r₁ s = true → r₂ s = true) (h : inForce k srcs shows r₂) : inForce k srcs shows r₁ := by
  unfold inForce at *
  apply Nat.le_trans h
  apply count_mono
  intro s hs
  cases hr : r₁ s with
  | false => simp_all
  | true => simp [hmore s hr] at hs

/-- BK-PM24 para limites: retirar fontes nunca aumenta um limite. -/
theorem retraction_never_raises_bound {α : Type} (k : Nat) (srcs : List α) (val : α → Nat) (r₁ r₂ : α → Bool)
    (hmore : ∀ s, r₁ s = true → r₂ s = true) (b : Nat) (h : boundAtLeast k srcs val r₂ b) :
    boundAtLeast k srcs val r₁ b :=
  retraction_only_narrows k srcs _ r₁ r₂ hmore h

theorem count_filter {α : Type} (p keep : α → Bool) (srcs : List α) :
    count p (srcs.filter keep) = count (fun s => p s && keep s) srcs := by
  induction srcs with
  | nil => simp [count]
  | cons s rest ih =>
    cases hk : keep s <;> simp [List.filter, hk, count, ih]

/-- BK-PM23: o modelo depois da retirada é o modelo aprendido só com as fontes que ficaram. -/
theorem retraction_is_rebuild {α : Type} (k : Nat) (srcs : List α) (shows r : α → Bool) :
    inForce k srcs shows r ↔ inForce k (srcs.filter (fun s => !r s)) shows (fun _ => false) := by
  unfold inForce
  rw [count_filter]
  simp

/-- BK-PM21: se as fontes do atacante são menos de `k`, todo item em vigor foi mostrado por uma fonte que não é
dele e não foi retirada. -/
theorem fewer_than_k_cannot_admit {α : Type} (k : Nat) (srcs : List α) (shows r attacker : α → Bool)
    (hfew : count attacker srcs < k) (h : inForce k srcs shows r) :
    ∃ s, s ∈ srcs ∧ attacker s = false ∧ shows s = true ∧ r s = false := by
  unfold inForce at h
  apply Classical.byContradiction
  intro hno
  have hall : ∀ s, s ∈ srcs → (shows s && !r s) = true → attacker s = true := by
    intro s hs hsr
    cases ha : attacker s with
    | true => rfl
    | false =>
      have hsr' : shows s = true ∧ r s = false := by simpa using hsr
      exact absurd ⟨s, hs, ha, hsr'.1, hsr'.2⟩ hno
  have hle := count_mono_mem (fun s => shows s && !r s) attacker srcs hall
  omega

/-- BK-PM21 para limites: menos de `k` fontes não levam um limite acima do maior valor das outras. -/
theorem fewer_than_k_cannot_raise_bound {α : Type} (k : Nat) (srcs : List α) (val : α → Nat) (r attacker : α → Bool)
    (hfew : count attacker srcs < k) (b : Nat) (h : boundAtLeast k srcs val r b) :
    ∃ s, s ∈ srcs ∧ attacker s = false ∧ b ≤ val s ∧ r s = false := by
  obtain ⟨s, hs, ha, hsh, hr⟩ := fewer_than_k_cannot_admit k srcs _ r attacker hfew h
  exact ⟨s, hs, ha, by simpa using hsh, hr⟩

/-- BK-PM20: com `k = 1` o modelo é a união: basta uma fonte não retirada. -/
theorem one_is_union {α : Type} (srcs : List α) (shows r : α → Bool) :
    inForce 1 srcs shows r ↔ ∃ s, s ∈ srcs ∧ shows s = true ∧ r s = false := by
  constructor
  · intro h
    obtain ⟨s, hs, _, h1, h2⟩ := fewer_than_k_cannot_admit 1 srcs shows r (fun _ => false)
      (by rw [count_none]; omega) h
    exact ⟨s, hs, h1, h2⟩
  · intro ⟨s, hs, h1, h2⟩
    unfold inForce
    induction srcs with
    | nil => cases hs
    | cons x rest ih =>
      simp only [count]
      cases List.mem_cons.mp hs with
      | inl hx => subst hx; simp [h1, h2]
      | inr hx => have := ih hx; omega

/-- BK-PM20: exigir mais fontes nunca alarga o modelo. -/
theorem more_sources_only_narrows {α : Type} (k₁ k₂ : Nat) (srcs : List α) (shows r : α → Bool)
    (hk : k₁ ≤ k₂) (h : inForce k₂ srcs shows r) : inForce k₁ srcs shows r :=
  Nat.le_trans hk h

end PossessioFormal.Suite.Corroborate
