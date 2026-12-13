-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Possessio-Context: asserção assinada para o backend (S-0002, BK-X10, BK-X11)

JWS do gate com vida de no máximo 30 s, presa a `aud`, `htm`, `htu` e `jti`. A assinatura é
oráculo (`sigOk`).
-/
namespace PossessioFormal.Suite

structure Assertion where
  iat : Nat
  exp : Nat
  aud : String
  htm : String
  htu : String
  jti : String
  sigOk : Bool

structure BackendRequest where
  now : Nat
  aud : String
  htm : String
  htu : String

def maxLifetime : Nat := 30

def verifyContext (a : Assertion) (r : BackendRequest) (seen : List String) (skew : Nat) : Bool :=
  a.sigOk && decide (a.exp ≤ a.iat + maxLifetime) && decide (a.iat ≤ r.now + skew) && decide (r.now ≤ a.exp + skew) &&
    a.aud == r.aud && a.htm == r.htm && a.htu == r.htu && !(seen.contains a.jti)

theorem verifyContext_spec {a : Assertion} {r : BackendRequest} {seen : List String} {skew : Nat}
    (h : verifyContext a r seen skew = true) :
    a.sigOk = true ∧ a.exp ≤ a.iat + 30 ∧ a.iat ≤ r.now + skew ∧ r.now ≤ a.exp + skew ∧
      a.aud = r.aud ∧ a.htm = r.htm ∧ a.htu = r.htu ∧ a.jti ∉ seen := by
  simp only [verifyContext, maxLifetime, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, Bool.not_eq_true'] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨hs, hl⟩, hi⟩, he⟩, ha⟩, hm⟩, hu⟩, hj⟩ := h
  refine ⟨hs, of_decide_eq_true hl, hi, he, ha, hm, hu, ?_⟩
  simpa using hj

theorem context_lifetime_at_most_30s {a : Assertion} {r : BackendRequest} {seen : List String} {skew : Nat}
    (h : verifyContext a r seen skew = true) : a.exp ≤ a.iat + 30 := by
  exact (verifyContext_spec h).2.1

theorem context_bound_to_request {a : Assertion} {r : BackendRequest} {seen : List String} {skew : Nat}
    (h : verifyContext a r seen skew = true) : a.aud = r.aud ∧ a.htm = r.htm ∧ a.htu = r.htu := by
  have s := verifyContext_spec h
  exact ⟨s.2.2.2.2.1, s.2.2.2.2.2.1, s.2.2.2.2.2.2.1⟩

theorem context_replay_rejected {a : Assertion} (r : BackendRequest) {seen : List String} (skew : Nat)
    (h : a.jti ∈ seen) : verifyContext a r seen skew = false := by
  cases hv : verifyContext a r seen skew
  · rfl
  · exact absurd h (verifyContext_spec hv).2.2.2.2.2.2.2

/-- O verificador só precisa lembrar o jti até exp + skew: depois disso o tempo já recusa. -/
theorem context_cache_ttl_suffices (a : Assertion) {r : BackendRequest} (seen : List String) {skew : Nat}
    (h : r.now > a.exp + skew) : verifyContext a r seen skew = false := by
  cases hv : verifyContext a r seen skew
  · rfl
  · have := (verifyContext_spec hv).2.2.2.1; omega

theorem context_accept_window {a : Assertion} {r : BackendRequest} {seen : List String} {skew : Nat}
    (h : verifyContext a r seen skew = true) : r.now ≤ a.iat + 30 + skew := by
  have s := verifyContext_spec h
  have := s.2.1; have := s.2.2.2.1; omega

end PossessioFormal.Suite
