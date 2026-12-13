-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Pacote de política assinado (BK-R12, BK-R14)

O gate aceita pacote assinado por chave que encadeia na raiz fixada localmente, só com versão maior
que a atual e dentro de `nextUpdate`. Afrouxar (rota para `monitor`/`off`, prova a menos) exige
também a segunda assinatura, local, da organização, em qualquer postura (BK-O11a: a exceção de `paranoia` em que
uma assinatura afrouxava foi revogada em 2026-12-07). O modelo com a postura e as mudanças indeterminadas é
`Sync.lean`. Anti-downgrade é piso local: nenhum pacote desliga.
-/
namespace PossessioFormal.Suite

structure Bundle where
  version : Nat
  nextUpdate : Nat
  /-- assinatura confere com a raiz fixada no gate -/
  pinnedRootSigOk : Bool
  /-- segunda assinatura, com chave local da organização -/
  localSigOk : Bool
  loosens : Bool
  /-- o que o pacote pede para a regra anti-downgrade (ignorado) -/
  antiDowngradeRequested : Bool

structure GateState where
  version : Nat
  antiDowngrade : Bool

def acceptBundle (s : GateState) (b : Bundle) (now : Nat) : Bool :=
  b.pinnedRootSigOk && decide (s.version < b.version) && decide (now < b.nextUpdate) && (!b.loosens || b.localSigOk)

def applyBundle (s : GateState) (b : Bundle) (now : Nat) : GateState :=
  if acceptBundle s b now then { version := b.version, antiDowngrade := s.antiDowngrade || true } else s

def applyAll (s : GateState) : List (Bundle × Nat) → GateState
  | [] => s
  | (b, t) :: rest => applyAll (applyBundle s b t) rest

theorem unsigned_bundle_refused {s : GateState} {b : Bundle} (now : Nat) (h : b.pinnedRootSigOk = false) :
    applyBundle s b now = s := by
  simp [applyBundle, acceptBundle, h]

theorem rollback_refused {s : GateState} {b : Bundle} (now : Nat) (h : b.version ≤ s.version) :
    applyBundle s b now = s := by
  simp [applyBundle, acceptBundle]
  intro _ hlt
  omega

theorem expired_bundle_refused {s : GateState} {b : Bundle} {now : Nat} (h : b.nextUpdate ≤ now) :
    applyBundle s b now = s := by
  simp [applyBundle, acceptBundle]
  intro _ _ hlt
  omega

/-- Afrouxar exige a segunda assinatura, em qualquer postura. -/
theorem loosening_needs_two_parties {s : GateState} {b : Bundle} {now : Nat}
    (hl : b.loosens = true) (h : acceptBundle s b now = true) :
    b.localSigOk = true := by
  simp only [acceptBundle, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at h
  rcases h.2 with h2 | h2
  · simp [hl] at h2
  · exact h2

theorem version_never_decreases (s : GateState) (bs : List (Bundle × Nat)) : s.version ≤ (applyAll s bs).version := by
  induction bs generalizing s with
  | nil => exact Nat.le_refl _
  | cons p rest ih =>
    obtain ⟨b, t⟩ := p
    simp only [applyAll]
    have step : s.version ≤ (applyBundle s b t).version := by
      unfold applyBundle
      split
      · rename_i ha
        simp only [acceptBundle, Bool.and_eq_true, decide_eq_true_eq] at ha
        exact Nat.le_of_lt ha.1.1.2
      · exact Nat.le_refl _
    exact Nat.le_trans step (ih _)

theorem anti_downgrade_floor (s : GateState) (bs : List (Bundle × Nat)) (h : s.antiDowngrade = true) :
    (applyAll s bs).antiDowngrade = true := by
  induction bs generalizing s with
  | nil => exact h
  | cons p rest ih =>
    obtain ⟨b, t⟩ := p
    simp only [applyAll]
    apply ih
    unfold applyBundle
    split <;> simp [h]

end PossessioFormal.Suite
