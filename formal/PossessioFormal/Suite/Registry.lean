-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Cadastro de aparelhos com escritor único (S-0006, BK-A30..A33, BK-A40)

Só `possessio-enroll` muda o estado; gate e IdP só acrescentam observações. Toda escrita vai para
um log só de acréscimo. Leitores guardam cache de no máximo 60 s, o que limita o atraso da revogação.
-/
namespace PossessioFormal.Suite

inductive Writer where
  | enroll | gate | idp
  deriving DecidableEq, Repr

inductive DeviceState where
  | active | suspended | revoked
  deriving DecidableEq, Repr

inductive Op where
  | setState (device : Nat) (s : DeviceState)
  | observe (device : Nat) (jkt : String)

structure Registry where
  states : Nat → DeviceState
  observations : List (Nat × String)
  audit : List (Writer × Nat)

def opDevice : Op → Nat
  | .setState d _ => d
  | .observe d _ => d

def applyOp (w : Writer) (op : Op) (r : Registry) : Registry :=
  let r := { r with audit := (w, opDevice op) :: r.audit }
  match op with
  | .setState d s => if w = .enroll then { r with states := fun x => if x = d then s else r.states x } else r
  | .observe d j => { r with observations := (d, j) :: r.observations }

def run : List (Writer × Op) → Registry → Registry
  | [], r => r
  | (w, op) :: ops, r => run ops (applyOp w op r)

theorem applyOp_states {w : Writer} (op : Op) (r : Registry) (hw : w ≠ .enroll) : (applyOp w op r).states = r.states := by
  cases op <;> simp [applyOp, hw]

theorem applyOp_audit (w : Writer) (op : Op) (r : Registry) : (applyOp w op r).audit = (w, opDevice op) :: r.audit := by
  cases op <;> simp [applyOp] <;> split <;> rfl

theorem only_enroll_changes_state (ops : List (Writer × Op)) (r : Registry)
    (h : ∀ p ∈ ops, p.1 ≠ .enroll) : (run ops r).states = r.states := by
  induction ops generalizing r with
  | nil => rfl
  | cons p ops ih =>
    obtain ⟨w, op⟩ := p
    simp only [run]
    rw [ih (applyOp w op r) (fun q hq => h q (List.mem_cons_of_mem _ hq)), applyOp_states op r (h (w, op) (by simp))]

theorem audit_is_append_only (ops : List (Writer × Op)) (r : Registry) :
    ∃ added, (run ops r).audit = added ++ r.audit ∧ added.length = ops.length := by
  induction ops generalizing r with
  | nil => exact ⟨[], by simp [run], rfl⟩
  | cons p ops ih =>
    obtain ⟨w, op⟩ := p
    obtain ⟨added, h1, h2⟩ := ih (applyOp w op r)
    refine ⟨added ++ [(w, opDevice op)], ?_, by simp [h2]⟩
    simp only [run, h1, applyOp_audit, List.append_assoc, List.singleton_append]

/-- Leitura com cache: dentro do TTL devolve o estado de quando buscou; depois, o atual. -/
def cachedRead (stateAt : Nat → DeviceState) (fetchedAt ttl now : Nat) : DeviceState :=
  if now < fetchedAt + ttl then stateAt fetchedAt else stateAt now

/-- Revogação vale para todo leitor em no máximo TTL segundos. -/
theorem revocation_latency_bounded {stateAt : Nat → DeviceState} {revokedAt fetchedAt ttl now : Nat}
    (hrev : ∀ t, revokedAt ≤ t → stateAt t = .revoked) (hlate : revokedAt + ttl ≤ now) :
    cachedRead stateAt fetchedAt ttl now = .revoked := by
  unfold cachedRead
  split
  · exact hrev _ (by omega)
  · exact hrev _ (by omega)

end PossessioFormal.Suite
