-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Dono da sessão da aplicação (S-0070, BK-AS01..AS08)

A regra roda sobre uma decisão já tomada, como `appSession` de `go/gate/appsession.go`. Cada sessão achada no
cabeçalho Cookie é uma chave; o estado diz o dono e o prazo. `proven` é o usuário do pedido que cumpriu a
exigência da rota e provou posse da chave. A leitura do cabeçalho (grafias, nomes, vírgulas) e a corrida entre a
consulta e a gravação ficam fora do modelo; os testes do pacote tratam delas.
-/
namespace PossessioFormal.Suite.AppSession

inductive Outcome where
  | pass | refusedBefore | outsideCookie | ambiguous | unavailable | proofRequired | otherSubject
  deriving DecidableEq, Repr

/-- Dono e fim do prazo de cada sessão. -/
abbrev Owners := Nat → Option (Nat × Nat)

structure Input where
  /-- a decisão anterior repassaria o pedido -/
  forward : Bool
  /-- há uma sessão declarada no endereço -/
  inTarget : Bool
  /-- o mesmo nome veio com valores diferentes -/
  ambiguous : Bool
  keys : List Nat
  proven : Option Nat
  storeUp : Bool
  now : Nat

def ownerAt (s : Owners) (k now : Nat) : Option Nat :=
  match s k with
  | some (o, u) => if now < u then some o else none
  | none => none

def foreign (s : Owners) (i : Input) : Bool :=
  i.keys.any fun k => match ownerAt s k i.now with
    | some o => i.proven != some o
    | none => false

/-- Toda consulta renova o prazo de quem já tem dono. -/
def renew (ttl : Nat) (s : Owners) (i : Input) : Owners := fun k =>
  if k ∈ i.keys then
    match ownerAt s k i.now with
    | some o => some (o, i.now + ttl)
    | none => s k
  else s k

def claim (ttl : Nat) (s : Owners) (i : Input) (p : Nat) : Owners := fun k =>
  if k ∈ i.keys then some (p, i.now + ttl) else s k

def decide (ttl : Nat) (s : Owners) (i : Input) : Outcome × Owners :=
  if !i.forward then (.refusedBefore, s)
  else if i.inTarget then (.outsideCookie, s)
  else if i.ambiguous then (.ambiguous, s)
  else if i.keys.isEmpty then (.pass, s)
  else if !i.storeUp then (.unavailable, s)
  else if foreign s i then
    (if i.proven.isNone then .proofRequired else .otherSubject, renew ttl s i)
  else match i.proven with
    | none => (.pass, renew ttl s i)
    | some p => (.pass, claim ttl s i p)

variable {ttl : Nat} {s : Owners} {i : Input}

/-- BK-AS02: a regra nunca transforma recusa em permissão. -/
theorem never_loosens (h : i.forward = false) : (decide ttl s i).1 ≠ .pass := by
  simp [decide, h]

/-- BK-AS01: uma sessão que tem dono não passa sem a prova do dono. O modo da rota nem entra na regra. -/
theorem owned_session_needs_its_owner {k o : Nat} (hk : k ∈ i.keys) (ho : ownerAt s k i.now = some o)
    (hp : i.proven ≠ some o) : (decide ttl s i).1 ≠ .pass := by
  have hf : foreign s i = true := by
    simp only [foreign, List.any_eq_true]
    exact ⟨k, hk, by simp [ho, hp]⟩
  have hne : i.keys.isEmpty = false := by
    cases hl : i.keys with
    | nil => rw [hl] at hk; cases hk
    | cons _ _ => rfl
  cases h1 : i.forward <;> cases h2 : i.inTarget <;> cases h3 : i.ambiguous <;> cases h4 : i.storeUp <;>
    cases h5 : i.proven <;> simp_all [decide]

/-- BK-AS03: sem resposta do guarda, um pedido com sessão declarada não passa. -/
theorem store_down_never_passes (h : i.storeUp = false) (hk : i.keys ≠ []) : (decide ttl s i).1 ≠ .pass := by
  have hne : i.keys.isEmpty = false := by cases hl : i.keys <;> simp_all
  cases h1 : i.forward <;> cases h2 : i.inTarget <;> cases h3 : i.ambiguous <;> simp_all [decide]

/-- Quem passa com prova fica dono de toda sessão que apresentou, pelo prazo inteiro. -/
theorem proven_pass_owns {p k : Nat} (hp : i.proven = some p) (hk : k ∈ i.keys)
    (h : (decide ttl s i).1 = .pass) : (decide ttl s i).2 k = some (p, i.now + ttl) := by
  have hne : i.keys.isEmpty = false := by
    cases hl : i.keys with
    | nil => rw [hl] at hk; cases hk
    | cons _ _ => rfl
  cases hf : i.forward <;> cases ht : i.inTarget <;> cases ha : i.ambiguous <;> cases hs : i.storeUp <;>
    cases hg : foreign s i <;> simp_all [decide, claim]

/-- BK-AS01 em dois pedidos: depois que `p` passou com a sessão `k`, quem não prova ser `p` não passa com ela
enquanto o prazo não vence. É o ataque do cliente conforme com o cookie de outra pessoa. -/
theorem stolen_session_refused {j : Input} {p k : Nat} (hp : i.proven = some p) (hk : k ∈ i.keys)
    (h : (decide ttl s i).1 = .pass) (hj : k ∈ j.keys) (ht : j.now < i.now + ttl) (hn : j.proven ≠ some p) :
    (decide ttl (decide ttl s i).2 j).1 ≠ .pass :=
  owned_session_needs_its_owner hj (by simp [ownerAt, proven_pass_owns hp hk h, ht]) hn

/-- Um pedido recusado não vira dono: quem era dono continua, e a sessão sem dono continua sem. -/
theorem refused_claims_nothing {k : Nat} (h : (decide ttl s i).1 ≠ .pass) :
    ownerAt (decide ttl s i).2 k i.now = ownerAt s k i.now ∨ ttl = 0 := by
  by_cases h0 : ttl = 0
  · exact Or.inr h0
  · left
    have hr : ownerAt (renew ttl s i) k i.now = ownerAt s k i.now := by
      by_cases hk : k ∈ i.keys
      · cases ho : ownerAt s k i.now with
        | none =>
          have : renew ttl s i k = s k := by simp [renew, hk, ho]
          simpa [ownerAt, this] using ho
        | some o =>
          have : renew ttl s i k = some (o, i.now + ttl) := by simp [renew, hk, ho]
          simp [ownerAt, this]; omega
      · have : renew ttl s i k = s k := by simp [renew, hk]
        simp [ownerAt, this]
    cases hf : i.forward <;> cases ht : i.inTarget <;> cases ha : i.ambiguous <;> cases he : i.keys.isEmpty <;>
      cases hs : i.storeUp <;> cases hg : foreign s i <;> cases hp : i.proven <;> simp_all [decide]

/-- Sem sessão declarada no pedido, a regra não muda nada. -/
theorem no_session_is_untouched (hf : i.forward = true) (ht : i.inTarget = false) (ha : i.ambiguous = false)
    (hk : i.keys = []) : decide ttl s i = (.pass, s) := by
  simp [decide, hf, ht, ha, hk]

/-- Risco aceito (BK-AS08): o cookie roubado antes de o dono usá-lo com prova fica com quem chegar primeiro. -/
theorem first_proven_user_wins_even_if_thief : ∃ i : Input, i.proven = some 666 ∧ i.keys = [1] ∧
    (decide 10 (fun _ => none) i).1 = .pass :=
  ⟨{ forward := true, inTarget := false, ambiguous := false, keys := [1], proven := some 666, storeUp := true, now := 0 },
    rfl, rfl, by simp [decide, foreign, ownerAt]⟩

end PossessioFormal.Suite.AppSession
