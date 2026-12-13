-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Contador de `cRLNumber` por intermediária (BK-A27, ST-193; decisão C de 2026-11-29)

O `pki.CRLPublisher` guarda, por intermediária (chave = AKI), o último número publicado. `next` dá o último + 1;
um número só é aceito se for maior que o último, e aceitar grava o número. `BuildCRL` continua sem estado: a
garantia de que o número só cresce mora aqui.
-/
namespace PossessioFormal.Suite.CrlNumber

/-- O último número publicado por intermediária (0 = nenhum). -/
abbrev Store := Nat → Nat

def next (s : Store) (aki : Nat) : Nat := s aki + 1

def accepts (s : Store) (aki n : Nat) : Bool := decide (s aki < n)

/-- Publicar: aceita e grava, ou recusa e deixa o estado. -/
def publish (s : Store) (aki n : Nat) : Store :=
  if accepts s aki n then fun k => if k = aki then n else s k else s

/-- O número que o publicador escolhe é sempre aceito. -/
theorem next_accepted (s : Store) (aki : Nat) : accepts s aki (next s aki) = true := by
  simp [accepts, next]

/-- Número menor ou igual ao último é recusado (rollback e repetição). -/
theorem regression_refused (s : Store) (aki n : Nat) (h : n ≤ s aki) : accepts s aki n = false := by
  simp [accepts]; omega

/-- Publicar nunca baixa o último número de nenhuma intermediária. -/
theorem publish_monotone (s : Store) (aki n k : Nat) : s k ≤ publish s aki n k := by
  unfold publish accepts
  by_cases h : s aki < n
  · simp [h]; split
    · next hk => subst hk; omega
    · exact Nat.le_refl _
  · simp [h]

/-- Publicar uma intermediária não muda o contador das outras (cada uma tem a sua CRL). -/
theorem publish_isolated (s : Store) (aki n k : Nat) (hk : k ≠ aki) : publish s aki n k = s k := by
  unfold publish; split <;> simp [hk]

/-- Uma publicação aceita deixa o número publicado como o último. -/
theorem accepted_is_last (s : Store) (aki n : Nat) (h : accepts s aki n = true) : publish s aki n aki = n := by
  simp [publish, h]

/-- Depois de publicar `n`, o mesmo `n` (ou qualquer um menor) é recusado. -/
theorem no_republish (s : Store) (aki n m : Nat) (h : accepts s aki n = true) (hm : m ≤ n) :
    accepts (publish s aki n) aki m = false := by
  apply regression_refused; rw [accepted_is_last s aki n h]; exact hm

/-- Em qualquer sequência de publicações, o último número de cada intermediária é monotônico. -/
theorem run_monotone (ps : List (Nat × Nat)) : ∀ (s : Store) (k : Nat),
    s k ≤ (ps.foldl (fun st p => publish st p.1 p.2) s) k := by
  induction ps with
  | nil => intro s k; simp
  | cons p ps ih =>
    intro s k
    simp only [List.foldl]
    exact Nat.le_trans (publish_monotone s p.1 p.2 k) (ih _ k)

end PossessioFormal.Suite.CrlNumber
