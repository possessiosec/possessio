-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Deceive: desvio só por sinal de alta confiança, modos pela prontidão (S-0013, BK-V10..V17, BK-V41)

A decisão segue `Diversion.decide` do `go/deceive`: em `off` nada muda e a sessão presa da rota é esquecida;
origem na lista de exceção segue o caminho normal; sessão já presa e dentro do prazo continua na zona (ou
recebe recusa rápida se a zona está cheia), nunca volta ao backend real (BK-V15); sinal que não é de alta
confiança segue normal; em `monitor` só conta; em `enforce` desvia, ou recusa rápido sem capacidade (BK-V13).

Os modos sobem de `monitor` para `enforce` só pela prontidão e voltam para `monitor` quando ela regride ou num
falso positivo, release ou schema novo; nada automático tira uma rota de `off` nem a põe em `off`.

O modelo segue o código como ele está: a sessão presa continua desviada depois do rebaixamento para `monitor`
(BK-V15). Por isso o teorema de `monitor` fala de sessão **nova**.
-/
namespace PossessioFormal.Suite.Deceive

inductive DMode where
  | off | monitor | enforce
  deriving DecidableEq, Repr

inductive Action where
  | normal | divert | fastRefuse
  deriving DecidableEq, Repr

/-- Sessões presas: chave (rota, sessão) e fim do prazo. -/
abbrev Sticky := List (Nat × Nat)

def heldUntil (s : Sticky) (k : Nat) : Option Nat := (s.find? (·.1 == k)).map (·.2)

def forget (s : Sticky) (k : Nat) : Sticky := s.filter (·.1 != k)

structure Input where
  mode : DMode
  key : Nat
  excepted : Bool
  room : Bool
  highConfidence : Bool
  now : Nat

/-- Decisão e novo estado das sessões presas. `maxSession` é a duração máxima. -/
def divert (maxSession : Nat) (s : Sticky) (i : Input) : Action × Sticky :=
  if i.mode = .off then (.normal, forget s i.key)
  else if i.excepted then (.normal, s)
  else
    let s' := match heldUntil s i.key with
      | some u => if i.now < u then s else forget s i.key
      | none => s
    match heldUntil s i.key with
    | some u =>
      if i.now < u then (if i.room then (.divert, s) else (.fastRefuse, s))
      else if !i.highConfidence then (.normal, s')
      else if i.mode = .monitor then (.normal, s')
      else if !i.room then (.fastRefuse, s')
      else (.divert, (i.key, i.now + maxSession) :: s')
    | none =>
      if !i.highConfidence then (.normal, s')
      else if i.mode = .monitor then (.normal, s')
      else if !i.room then (.fastRefuse, s')
      else (.divert, (i.key, i.now + maxSession) :: s')

/-- A sessão está presa e dentro do prazo. -/
def held (s : Sticky) (k now : Nat) : Prop := ∃ u, heldUntil s k = some u ∧ now < u

instance (s : Sticky) (k now : Nat) : Decidable (held s k now) :=
  match h : heldUntil s k with
  | some u => if hu : now < u then isTrue ⟨u, h, hu⟩ else isFalse (fun ⟨v, hv, hl⟩ => by rw [h] at hv; cases hv; exact hu hl)
  | none => isFalse (fun ⟨v, hv, _⟩ => by rw [h] at hv; cases hv)

section
variable {m : Nat} {s : Sticky} {i : Input}

/-- BK-V11: com o módulo em `off`, o gate se comporta como sem ele. -/
theorem off_is_normal (h : i.mode = .off) : (divert m s i).1 = .normal := by
  simp [divert, h]

/-- BK-V14: origem na lista de exceção (ou liberada por um operador) segue o caminho normal. -/
theorem exception_is_normal (h : i.excepted = true) : (divert m s i).1 = .normal := by
  unfold divert; split <;> simp_all

theorem not_held_of_none {k now : Nat} (h : heldUntil s k = none) : ¬ held s k now := by
  rintro ⟨u, hu, _⟩; rw [h] at hu; cases hu

theorem not_held_of_late {k now u : Nat} (h : heldUntil s k = some u) (hl : ¬ now < u) : ¬ held s k now := by
  rintro ⟨v, hv, hlt⟩; rw [h] at hv; cases hv; exact hl hlt

/-- BK-V10: só sinal de alta confiança abre um desvio; o resto do desvio é sessão já presa. -/
theorem divert_needs_signal_or_held (h : (divert m s i).1 = .divert) :
    i.highConfidence = true ∨ held s i.key i.now := by
  unfold divert at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · split at h
      · rename_i u hu
        split at h
        · right; exact ⟨u, hu, by assumption⟩
        · left; cases hc : i.highConfidence <;> simp_all
      · left; cases hc : i.highConfidence <;> simp_all

/-- BK-V11: em `monitor`, nenhuma sessão nova é desviada. -/
theorem monitor_never_diverts_new_session (hm : i.mode = .monitor) (hn : ¬ held s i.key i.now) :
    (divert m s i).1 ≠ .divert := by
  unfold divert
  simp only [hm]
  split
  · simp at *
  · split
    · simp
    · split
      · rename_i u hu
        have hl : ¬ i.now < u := fun hl => hn ⟨u, hu, hl⟩
        simp only [hl, ite_false]
        repeat (first | (split <;> simp) | simp)
      · repeat (first | (split <;> simp) | simp)

/-- BK-V13: sem capacidade na zona, nada é desviado; o resultado é recusa rápida ou caminho normal. -/
theorem full_zone_never_diverts (hr : i.room = false) : (divert m s i).1 ≠ .divert := by
  unfold divert
  split
  · simp
  · split
    · simp
    · split
      · split
        · simp [hr]
        · repeat (first | (split <;> simp_all) | simp_all)
      · repeat (first | (split <;> simp_all) | simp_all)

/-- BK-V15: sessão presa e dentro do prazo nunca volta ao backend real enquanto o módulo está ligado e a
origem não foi liberada. -/
theorem held_session_never_returns (ho : i.mode ≠ .off) (he : i.excepted = false) (hh : held s i.key i.now) :
    (divert m s i).1 ≠ .normal := by
  obtain ⟨u, hu, hl⟩ := hh
  simp only [divert, ho, he, hu, hl, ite_false, ite_true, Bool.false_eq_true]
  split <;> simp

/-- O prazo da sessão presa é o momento do desvio mais `maxSession`. -/
theorem new_diversion_holds_for_max_session (h : (divert m s i).1 = .divert) (hn : ¬ held s i.key i.now) :
    heldUntil (divert m s i).2 i.key = some (i.now + m) := by
  unfold divert at *
  split at h
  · simp at h
  · split at h
    · simp at h
    · rename_i h0 h1
      simp only [h0, h1, ite_false]
      split at h
      · rename_i u hu
        have hl : ¬ i.now < u := fun hl => hn ⟨u, hu, hl⟩
        simp only [hl, ite_false] at h ⊢
        repeat (first | (split at h <;> simp_all [heldUntil]) | simp_all [heldUntil])
      · rename_i hu
        simp only at h ⊢
        repeat (first | (split at h <;> simp_all [heldUntil]) | simp_all [heldUntil])

end

/-! ## Modos (BK-V11, BK-V16, BK-V17) -/

/-- Rechecagem diária: `monitor` pronto sobe; `enforce` não pronto desce; `off` fica. -/
def recheck (m : DMode) (ready : Bool) : DMode :=
  match m, ready with
  | .monitor, true => .enforce
  | .enforce, false => .monitor
  | m, _ => m

/-- Falso positivo, schema novo ou release nova (BK-V17, BK-V41). -/
def demote : DMode → DMode
  | .enforce => .monitor
  | m => m

theorem recheck_never_leaves_off (r : Bool) : recheck .off r = .off := by cases r <;> rfl

theorem recheck_never_turns_off {m : DMode} {r : Bool} (h : m ≠ .off) : recheck m r ≠ .off := by
  cases m <;> cases r <;> simp_all [recheck]

theorem enforce_only_with_readiness {m : DMode} {r : Bool} (h : recheck m r = .enforce) : m = .enforce ∨ r = true := by
  cases m <;> cases r <;> simp_all [recheck]

theorem regression_returns_to_monitor : recheck .enforce false = .monitor := rfl

theorem demote_never_turns_off {m : DMode} (h : m ≠ .off) : demote m ≠ .off := by
  cases m <;> simp_all [demote]

theorem demote_from_enforce : demote .enforce = .monitor := rfl

theorem demote_never_raises (m : DMode) : demote m ≠ .enforce := by cases m <;> simp [demote]

/-! ## Prontidão (BK-V16) -/

structure Criteria where
  windowDays : Nat
  endpointPct : Nat
  fieldPct : Nat
  minEvents : Nat

structure Evidence where
  windowDays : Nat
  endpointsObserved : Nat
  endpointsLearned : Nat
  fieldsObserved : Nat
  fieldsLearned : Nat
  validatorsPass : Bool
  /-- latência e tamanho dentro da distância KS configurada (oráculo) -/
  ksOk : Bool
  falsePositives : Nat
  wouldDivert : Nat

def atLeast (learned observed pct : Nat) : Bool :=
  decide (0 < observed) && decide (learned ≤ observed) && decide (pct * observed ≤ 100 * learned)

def ready (c : Criteria) (e : Evidence) : Bool :=
  decide (c.windowDays ≤ e.windowDays) && atLeast e.endpointsLearned e.endpointsObserved c.endpointPct
    && atLeast e.fieldsLearned e.fieldsObserved c.fieldPct && e.validatorsPass && e.ksOk
    && decide (e.falsePositives = 0) && decide (c.minEvents ≤ e.wouldDivert)

/-- `NewCriteria`: janela de pelo menos 7 dias e pelo menos um evento. -/
def Criteria.valid (c : Criteria) : Prop := 7 ≤ c.windowDays ∧ 1 ≤ c.minEvents ∧ 0 < c.endpointPct ∧ 0 < c.fieldPct

theorem ready_requires_zero_false_positives {c : Criteria} {e : Evidence} (h : ready c e = true) : e.falsePositives = 0 := by
  simp [ready] at h; exact h.1.2

theorem ready_requires_window_and_events {c : Criteria} {e : Evidence} (hc : c.valid) (h : ready c e = true) :
    7 ≤ e.windowDays ∧ 1 ≤ e.wouldDivert := by
  simp [ready] at h
  obtain ⟨hw, _, he, _⟩ := hc
  omega

theorem ready_requires_convincing_fake {c : Criteria} {e : Evidence} (h : ready c e = true) :
    e.validatorsPass = true ∧ e.ksOk = true := by
  simp [ready] at h; exact ⟨h.1.1.1.2, h.1.1.2⟩

theorem ready_requires_coverage {c : Criteria} {e : Evidence} (h : ready c e = true) :
    c.endpointPct * e.endpointsObserved ≤ 100 * e.endpointsLearned ∧ 0 < e.endpointsObserved := by
  simp [ready, atLeast] at h
  omega

end PossessioFormal.Suite.Deceive
