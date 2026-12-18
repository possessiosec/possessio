-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Sinais do provedor de identidade (emenda ao S-0063, BK-RV05..RV11, ST-890..ST-894)

Modelo de `go/ssfrecv` (`Receiver.Revoked`, as escritas do `Store`) e de `Gate.revocation`, sem a criptografia:

* as marcas: corte (instante), estado da conta (bloqueada ou não, com o instante do evento) e sessão;
* a decisão sobre um token verificado (BK-RV10) e o armazenamento fora do ar (BK-RV11);
* as escritas que guardam o mais novo (BK-RV07): a ordem de entrega não muda o resultado.
-/
namespace PossessioFormal.Suite.RevocationSignals

/-- O estado da conta: bloqueada ou não, e o instante do evento que o pôs. -/
structure State where
  blocked : Bool
  time : Nat

structure Marks where
  cut : Nat          -- 0 = nenhum corte
  state : State
  session : Bool

inductive Verdict | ok | blocked | revoked | session | unavailable
  deriving DecidableEq

/-- `Receiver.Revoked` e `Gate.revocation`: `none` é o armazenamento fora do ar. -/
def check : Option Marks → Nat → Bool → Verdict
  | none, _, _ => .unavailable
  | some m, iat, hasIat =>
    if m.state.blocked then .blocked
    else if m.cut > 0 && (!hasIat || decide (iat ≤ m.cut)) then .revoked
    else if m.session then .session
    else .ok

/-- `Store.Cut`: fica o maior. -/
def cut (c a : Nat) : Nat := max c a

/-- `Store.SetBlocked`: fica o evento de instante mais novo (empate: o que chega por último). -/
def setState (s n : State) : State := if s.time > n.time then s else n

/-- Armazenamento fora do ar nunca vale como "não revogado" (ST-894). -/
theorem store_down_never_ok (iat : Nat) (h : Bool) : check none iat h ≠ .ok := by simp [check]

/-- Token emitido até o corte cai (ST-890). -/
theorem token_before_cut_revoked (m : Marks) (iat : Nat) (hb : m.state.blocked = false) (hc : 0 < m.cut)
    (hi : iat ≤ m.cut) : check (some m) iat true = .revoked := by
  simp [check, hb, Nat.pos_iff_ne_zero.mp hc, hi]

/-- Diante de um corte, token sem iat cai: não há como provar que é posterior. -/
theorem no_iat_with_cut_revoked (m : Marks) (iat : Nat) (hb : m.state.blocked = false) (hc : 0 < m.cut) :
    check (some m) iat false = .revoked := by
  simp [check, hb, Nat.pos_iff_ne_zero.mp hc]

/-- Token emitido depois do corte, sem bloqueio nem sessão marcada, vale: o sinal não derruba o login novo. -/
theorem token_after_cut_ok (m : Marks) (iat : Nat) (hb : m.state.blocked = false) (hs : m.session = false)
    (hi : m.cut < iat) : check (some m) iat true = .ok := by
  have : ¬ iat ≤ m.cut := Nat.not_le.mpr hi
  simp [check, hb, hs, this]

/-- Conta bloqueada derruba todo token, de qualquer instante (ST-890). -/
theorem blocked_always (m : Marks) (iat : Nat) (h : Bool) (hb : m.state.blocked = true) :
    check (some m) iat h = .blocked := by simp [check, hb]

/-- Só o estado `ok` passa, e ele exige marcas lidas: nenhum token passa sem a consulta. -/
theorem ok_needs_marks (o : Option Marks) (iat : Nat) (h : Bool) (hok : check o iat h = .ok) : o.isSome := by
  cases o <;> simp_all [check]

/-- O corte é comutativo e idempotente: a ordem e a repetição da entrega não mudam o corte (ST-891, ST-893). -/
theorem cut_comm (c a b : Nat) : cut (cut c a) b = cut (cut c b) a := by
  simp [cut, Nat.max_assoc, Nat.max_comm a b]

theorem cut_idem (c a : Nat) : cut (cut c a) a = cut c a := by simp [cut, Nat.max_assoc]

theorem cut_monotone (c a : Nat) : c ≤ cut c a := Nat.le_max_left c a

/-- Estado: um evento mais velho nunca desfaz um mais novo, em qualquer ordem de entrega (ST-891). -/
theorem state_newest_wins (s old new : State) (h : old.time < new.time) (hs : s.time ≤ new.time) :
    setState (setState s new) old = setState s new := by
  unfold setState
  by_cases h1 : s.time > new.time
  · omega
  · simp [h1]; omega

theorem state_order_independent (s a b : State) (h : a.time < b.time) (hs : s.time ≤ b.time) :
    setState (setState s a) b = setState (setState s b) a := by
  have hb : ¬ s.time > b.time := Nat.not_lt.mpr hs
  have hab : ¬ a.time > b.time := Nat.not_lt.mpr (Nat.le_of_lt h)
  have hba : b.time > a.time := h
  unfold setState
  by_cases h1 : s.time > a.time <;> simp [h1, hb, hab, hba]

/-- Reativação depois da desativação libera; desativação depois da reativação bloqueia (o mais novo manda). -/
theorem enable_after_disable (s : State) (t1 t2 : Nat) (h : t1 < t2) (hs : s.time ≤ t1) :
    (setState (setState s ⟨true, t1⟩) ⟨false, t2⟩).blocked = false := by
  have h1 : ¬ s.time > t1 := Nat.not_lt.mpr hs
  have h2 : ¬ t1 > t2 := Nat.not_lt.mpr (Nat.le_of_lt h)
  simp [setState, h1, h2]

end PossessioFormal.Suite.RevocationSignals
