-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Passkey presa à chave DPoP da sessão (BK-W4, BK-W9, BK-W14: jkt no challenge, step-up, quarentena)

O challenge grava o jkt do proof que o pediu; a asserção só vale com proof da mesma chave, para a
mesma operação, uma vez. O challenge só é consumido depois que o verificador WebAuthn aceitou.
A verificação WebAuthn é oráculo (`webauthnOk`).
-/
namespace PossessioFormal.Suite

inductive Purpose where
  | login | stepUp | register
  deriving DecidableEq, Repr

structure Challenge where
  jkt : String
  purpose : Purpose
  opHash : Option String
  used : Bool

structure Delivery where
  proofJkt : String
  opHash : Option String
  userVerified : Bool
  webauthnOk : Bool

inductive PasskeyResult where
  | ok | replayed | badAssertion | jktMismatch | operationMismatch | noUserVerification
  deriving DecidableEq, Repr

def deliver (c : Challenge) (d : Delivery) : PasskeyResult × Challenge :=
  if c.used then (.replayed, c)
  else if !d.webauthnOk then (.badAssertion, c)
  else
    let c' := { c with used := true }
    if d.proofJkt ≠ c.jkt then (.jktMismatch, c')
    else if c.opHash ≠ d.opHash then (.operationMismatch, c')
    else if c.purpose = .stepUp && !d.userVerified then (.noUserVerification, c')
    else (.ok, c')

theorem passkey_ok_requires_same_key {c : Challenge} {d : Delivery} (h : (deliver c d).1 = .ok) :
    d.proofJkt = c.jkt ∧ d.opHash = c.opHash ∧ d.webauthnOk = true := by
  unfold deliver at h
  by_cases hu : c.used
  · simp [hu] at h
  by_cases hw : d.webauthnOk
  · by_cases hj : d.proofJkt = c.jkt
    · by_cases ho : c.opHash = d.opHash
      · exact ⟨hj, ho.symm, hw⟩
      · simp [hu, hw, hj, ho] at h
    · simp [hu, hw, hj] at h
  · simp [hu, hw] at h

theorem step_up_requires_user_verification {c : Challenge} {d : Delivery} (hp : c.purpose = .stepUp)
    (h : (deliver c d).1 = .ok) : d.userVerified = true := by
  unfold deliver at h
  by_cases hu : c.used
  · simp [hu] at h
  by_cases hw : d.webauthnOk
  · by_cases hj : d.proofJkt = c.jkt
    · by_cases ho : c.opHash = d.opHash
      · by_cases hv : d.userVerified
        · exact hv
        · simp [hu, hw, hj, ho, hp, hv] at h
      · simp [hu, hw, hj, ho] at h
    · simp [hu, hw, hj] at h
  · simp [hu, hw] at h

theorem challenge_single_use (c : Challenge) (d d2 : Delivery) (h : (deliver c d).1 = .ok) :
    (deliver (deliver c d).2 d2).1 = .replayed := by
  have hu : c.used = false := by
    cases e : c.used
    · rfl
    · simp [deliver, e] at h
  have hw : d.webauthnOk = true := (passkey_ok_requires_same_key h).2.2
  have hst : (deliver c d).2.used = true := by
    unfold deliver
    simp only [hu, hw, Bool.false_eq_true, ↓reduceIte, Bool.not_true]
    split <;> (try split) <;> (try split) <;> rfl
  generalize (deliver c d).2 = c2 at hst ⊢
  unfold deliver
  simp [hst]

theorem bad_assertion_does_not_consume {c : Challenge} {d : Delivery} (h : d.webauthnOk = false) :
    (deliver c d).2 = c := by
  simp [deliver, h]
  split <;> rfl

theorem key_mismatch_consumes {c : Challenge} {d : Delivery} (hu : c.used = false) (hw : d.webauthnOk = true)
    (hj : d.proofJkt ≠ c.jkt) : deliver c d = (.jktMismatch, { c with used := true }) := by
  simp [deliver, hu, hw, hj]

inductive Level where
  | full | reduced
  deriving DecidableEq, Repr

/-- BK-W14: passkey nova usada em aparelho desconhecido fica em quarentena até o prazo ou confirmação. -/
def deviceLevel (passkeyAge quarantine : Nat) (deviceKnown confirmedElsewhere : Bool) : Level :=
  if !deviceKnown && passkeyAge < quarantine && !confirmedElsewhere then .reduced else .full

theorem young_passkey_on_unknown_device_is_quarantined {age q : Nat} (h : age < q) :
    deviceLevel age q false false = .reduced := by
  simp [deviceLevel, h]

/-! ## Cadastro de passkey (BK-W5, BK-W20, ST-14)

Cadastrar passkey exige sessão em aparelho cadastrado e um step-up aceito cuja operação é o cadastro
daquele usuário naquele aparelho. `regOp` é o hash dessa operação (injetivo em usuário e aparelho é
hipótese sobre SHA-256, fora do modelo). -/

structure RegistrationRequest where
  subject : String
  device : String
  deviceRegistered : Bool
  stepUp : PasskeyResult
  approvedOp : Option String

def approveRegistration (regOp : String → String → String) (r : RegistrationRequest) : Bool :=
  r.deviceRegistered && r.device != "" && r.stepUp == .ok && r.approvedOp == some (regOp r.subject r.device)

theorem registration_needs_registered_device {regOp : String → String → String} {r : RegistrationRequest}
    (h : approveRegistration regOp r = true) : r.deviceRegistered = true := by
  simp only [approveRegistration, Bool.and_eq_true] at h
  exact h.1.1.1

theorem registration_needs_step_up_for_this_operation {regOp : String → String → String} {r : RegistrationRequest}
    (h : approveRegistration regOp r = true) : r.stepUp = .ok ∧ r.approvedOp = some (regOp r.subject r.device) := by
  simp only [approveRegistration, Bool.and_eq_true, beq_iff_eq] at h
  exact ⟨h.1.2, h.2⟩

/-- Um step-up aprovado para outra operação nunca aprova o cadastro (ST-14). -/
theorem step_up_of_other_operation_never_registers {regOp : String → String → String} {r : RegistrationRequest}
    (hne : r.approvedOp ≠ some (regOp r.subject r.device)) : approveRegistration regOp r = false := by
  cases h : approveRegistration regOp r
  · rfl
  · exact absurd (registration_needs_step_up_for_this_operation h).2 hne

/-- Ligando ao `deliver`: se o desafio de step-up foi emitido para a operação de cadastro e a entrega deu
`ok`, a operação entregue é a de cadastro. -/
theorem delivered_step_up_is_for_registration {c : Challenge} {d : Delivery} {op : String}
    (hc : c.opHash = some op) (h : (deliver c d).1 = .ok) : d.opHash = some op := by
  rw [(passkey_ok_requires_same_key h).2.1, hc]

end PossessioFormal.Suite
