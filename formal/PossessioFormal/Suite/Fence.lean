-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Fence: comando assinado, simulação antes do apply, confirmação e rollback (S-0017, BK-N112..N123)

Modelo de uma porta da aplicação, como `fence.Handle`, `Tick`, `Start` e `Clear`. Um comando só é
consumido depois de passar assinatura, prazo, host, repetição e número de assinaturas; dali em diante é
consumido mesmo que seja recusado depois (escopo, plano, trava). Só `apply` cria uma regra, e ela nasce
provisória e guarda a regra confirmada que substituiu (`previous`). Sem `confirm` dentro da janela, com
`confirm` atrasado, com falha do backend no `apply` ou ao reiniciar, a provisória sai e a confirmada anterior
volta, se o backend a reinstalar (P-B, P-C); por três falhas de saúde seguidas sai tudo. Um `confirm` repetido
sobre regra já confirmada não muda nada. Tempos em segundos; assinaturas são um oráculo (`sigOk`). Segue
`go/sensor/internal/fence/fence.go` (`Handle`, `Tick`, `Start`, `rollback`, `restore`) como está em 2026-11-30.
-/
namespace PossessioFormal.Suite.Fence

inductive Action where
  | simulate | apply | confirm | remove
  deriving DecidableEq, Repr

structure Command where
  id : Nat
  seq : Nat
  host : Nat
  issuedAt : Nat
  expiresAt : Nat
  action : Action
  /-- chave da regra normalizada (porta, protocolo, origens permitidas) -/
  rule : Nat
  /-- a regra está no escopo local (porta listada, não 22/3389/5985/5986, ≤ 64 redes, TCP) -/
  inScope : Bool
  planHash : Nat
  acceptUnseenGate : Bool
  /-- a assinatura confere com chaves de operador da configuração local -/
  sigOk : Bool
  /-- número de operadores distintos que assinaram -/
  signers : Nat

structure Policy where
  host : Nat
  requiredApply : Nat
  confirmWindow : Nat

def maxValidity : Nat := 900
def clockSkew : Nat := 120
def planMaxAge : Nat := 1800
def healthFailures : Nat := 3

structure Sim where
  hash : Nat
  rule : Nat
  at_ : Nat
  allowedSourceSeen : Bool

structure Active where
  rule : Nat
  confirmBy : Nat
  confirmed : Bool
  /-- regra confirmada que esta provisória substituiu (`Active.Previous`); vazia numa regra confirmada -/
  previous : Option Nat

structure State where
  lastSeq : Nat
  seen : List Nat
  sims : List Sim
  active : Option Active
  fails : Nat

inductive Result where
  | ok
  | refused
  deriving DecidableEq, Repr

/-- Verificações anteriores ao consumo (assinatura, prazo, host, repetição, assinaturas suficientes). -/
def authentic (pol : Policy) (s : State) (c : Command) (now : Nat) : Bool :=
  c.sigOk && decide (c.issuedAt < c.expiresAt) && decide (c.expiresAt - c.issuedAt ≤ maxValidity)
    && decide (c.issuedAt ≤ now + clockSkew) && decide (now < c.expiresAt) && decide (c.host = pol.host)
    && !(s.seen.contains c.id) && decide (s.lastSeq < c.seq)
    && decide ((if c.action = .apply then pol.requiredApply else 1) ≤ c.signers)

def findSim (sims : List Sim) (h : Nat) : Option Sim := sims.find? (·.hash == h)

/-- `confirmedBase`: a regra confirmada sob a porta, seja a ativa, seja a que a provisória ativa substituiu. -/
def confirmedBase (a : Option Active) : Option Nat :=
  match a with
  | some x => if x.confirmed then some x.rule else x.previous
  | none => none

/-- `restore`: tira a regra da porta e reinstala a confirmada anterior, se houver e o backend aceitar
(`restoreOk`); senão a porta fica sem regra da fence. -/
def restore (s : State) (prev : Option Nat) (restoreOk : Bool) : State :=
  match prev with
  | some r => if restoreOk then { s with active := some ⟨r, 0, true, none⟩ } else { s with active := none }
  | none => { s with active := none }

/-- `installOk` e `restoreOk` são os resultados do backend (iptables, nft, netsh) ao instalar a regra nova e
ao reinstalar a anterior; `plan` é o que a simulação viu. -/
def handle (pol : Policy) (s : State) (c : Command) (now : Nat) (installOk allowedSeen : Bool) (planHash : Nat)
    (restoreOk : Bool := true) : State × Result :=
  if !authentic pol s c now then (s, .refused) else
  let s := { s with lastSeq := c.seq, seen := c.id :: s.seen }
  if !c.inScope then (s, .refused) else
  match c.action with
  | .simulate => ({ s with sims := ⟨planHash, c.rule, now, allowedSeen⟩ :: s.sims }, .ok)
  | .apply =>
    match findSim s.sims c.planHash with
    | none => (s, .refused)
    | some sim =>
      if sim.rule ≠ c.rule ∨ planMaxAge < now - sim.at_ then (s, .refused)
      else if !sim.allowedSourceSeen && !c.acceptUnseenGate then (s, .refused)
      else if !installOk then (restore s (confirmedBase s.active) restoreOk, .refused)
      else ({ s with active := some ⟨c.rule, now + pol.confirmWindow, false, confirmedBase s.active⟩,
                     sims := s.sims.filter (·.hash != c.planHash) }, .ok)
  | .confirm =>
    match s.active with
    | some a =>
      if a.rule ≠ c.rule then (s, .refused)
      else if a.confirmed then (s, .ok)
      else if a.confirmBy < now then (restore s a.previous restoreOk, .refused)
      else ({ s with active := some { a with confirmed := true, previous := none }, fails := 0 }, .ok)
    | none => (s, .refused)
  | .remove => ({ s with active := none }, .ok)

/-- Um ciclo do relógio: provisória vencida sai e a confirmada anterior volta; confirmada com três falhas de
saúde seguidas sai. -/
def tick (s : State) (now : Nat) (healthy : Bool) (restoreOk : Bool := true) : State :=
  match s.active with
  | none => s
  | some a =>
    if !a.confirmed then (if a.confirmBy < now then restore s a.previous restoreOk else s)
    else if healthy then { s with fails := 0 }
    else if healthFailures ≤ s.fails + 1 then { s with active := none, fails := 0 }
    else { s with fails := s.fails + 1 }

/-- O processo reiniciado: o que fica na memória (simulações, falhas de saúde seguidas) se perde; o estado gravado
(última sequência, ids vistos, regra ativa) volta. `go/sensor/internal/fence`: `New` com o `State` gravado. -/
def reboot (s : State) : State := { s with sims := [], fails := 0 }

/-- BK-N123: reiniciar nunca esquece a proteção contra repetição nem a regra que estava na porta. -/
theorem reboot_keeps_replay_state (s : State) :
    (reboot s).lastSeq = s.lastSeq ∧ (reboot s).seen = s.seen ∧ (reboot s).active = s.active := by
  simp [reboot]

/-- Uma simulação feita antes do reinício não serve para um `apply` depois dele. -/
theorem reboot_forgets_simulations (s : State) (h : Nat) : findSim (reboot s).sims h = none := by
  simp [reboot, findSim]

/-- Reinício: só regra confirmada volta (BK-N120); a provisória sai e a confirmada anterior é reposta. -/
def start (s : State) (restoreOk : Bool := true) : State :=
  match s.active with
  | some a => if a.confirmed then s else restore s a.previous restoreOk
  | none => s

/-- `possessio-fence clear` local (BK-N122). -/
def clear (s : State) : State := { s with active := none }

@[simp] theorem restore_lastSeq (s : State) (p : Option Nat) (r : Bool) : (restore s p r).lastSeq = s.lastSeq := by
  unfold restore; split <;> (try split) <;> rfl

@[simp] theorem restore_seen (s : State) (p : Option Nat) (r : Bool) : (restore s p r).seen = s.seen := by
  unfold restore; split <;> (try split) <;> rfl

/-- O que `restore` deixa na porta é uma regra confirmada ou nada: nunca uma provisória. -/
theorem restore_never_provisional (s : State) (p : Option Nat) (r : Bool) {a : Active}
    (h : (restore s p r).active = some a) : a.confirmed = true := by
  unfold restore at h
  split at h
  · split at h
    · simp at h; rw [← h]
    · simp at h
  · simp at h

/-- Com o backend aceitando, `restore` repõe exatamente a regra confirmada anterior (P-B). -/
theorem restore_puts_previous_back (s : State) (r : Nat) :
    (restore s (some r) true).active = some ⟨r, 0, true, none⟩ := by
  simp [restore]

section
variable {pol : Policy} {s : State} {c : Command} {now : Nat} {ok seen rok : Bool} {ph : Nat}

/-- O que falha antes do consumo não muda nada, nem a proteção contra repetição. -/
theorem unauthentic_leaves_state (h : authentic pol s c now = false) :
    handle pol s c now ok seen ph rok = (s, .refused) := by
  simp [handle, h]

/-- BK-N123: passou das verificações de autenticidade, o comando fica consumido, mesmo recusado depois. -/
theorem authentic_command_consumed (h : authentic pol s c now = true) :
    (handle pol s c now ok seen ph rok).1.lastSeq = c.seq ∧ c.id ∈ (handle pol s c now ok seen ph rok).1.seen := by
  unfold handle
  simp only [h, Bool.not_true, Bool.false_eq_true, ite_false]
  repeat' split
  all_goals simp

theorem lastSeq_never_decreases : s.lastSeq ≤ (handle pol s c now ok seen ph rok).1.lastSeq := by
  by_cases h : authentic pol s c now = true
  · rw [(authentic_command_consumed h).1]
    simp only [authentic, Bool.and_eq_true, decide_eq_true_eq] at h
    exact Nat.le_of_lt h.1.2
  · simp at h; rw [unauthentic_leaves_state h]; exact Nat.le_refl _

/-- O mesmo comando, entregue de novo depois de consumido, é recusado sem efeito. -/
theorem replay_refused (h : authentic pol s c now = true) (now' : Nat) (ok' seen' rok' : Bool) (ph' : Nat) :
    let s' := (handle pol s c now ok seen ph rok).1
    handle pol s' c now' ok' seen' ph' rok' = (s', .refused) := by
  intro s'
  apply unauthentic_leaves_state
  have hseq := (authentic_command_consumed (ok := ok) (seen := seen) (ph := ph) (rok := rok) h).1
  simp [authentic, s', hseq]

/-- BK-N112: comando aceito vale no máximo 15 minutos. -/
theorem validity_at_most_15_minutes (h : authentic pol s c now = true) : c.expiresAt - c.issuedAt ≤ 900 := by
  simp [authentic, maxValidity] at h
  omega

/-- BK-N113: `apply` aceito tem pelo menos o número de assinaturas da configuração local. -/
theorem apply_needs_threshold (hc : c.action = .apply) (h : (handle pol s c now ok seen ph rok).2 = .ok) :
    pol.requiredApply ≤ c.signers := by
  by_cases ha : authentic pol s c now = true
  · simp [authentic, hc] at ha
    omega
  · simp at ha; rw [unauthentic_leaves_state ha] at h; cases h

/-- BK-N115, BK-N116: `apply` aceito nomeia uma simulação da mesma regra feita há no máximo 30 minutos, que viu
uma origem permitida ou foi aceita sem ela de forma explícita; a regra instalada nasce provisória e guarda a
confirmada que substituiu. -/
theorem apply_needs_matching_simulation (hc : c.action = .apply) (h : (handle pol s c now ok seen ph rok).2 = .ok) :
    ∃ sim, findSim s.sims c.planHash = some sim ∧ sim.rule = c.rule ∧ now - sim.at_ ≤ planMaxAge ∧
      (sim.allowedSourceSeen = true ∨ c.acceptUnseenGate = true) ∧
      (handle pol s c now ok seen ph rok).1.active =
        some ⟨c.rule, now + pol.confirmWindow, false, confirmedBase s.active⟩ := by
  by_cases ha : authentic pol s c now = true
  · by_cases hs : c.inScope = true
    · cases hf : findSim s.sims c.planHash with
      | none => simp [handle, ha, hs, hc, hf] at h
      | some sim =>
        by_cases h1 : sim.rule = c.rule ∧ now - sim.at_ ≤ planMaxAge
        · by_cases h2 : sim.allowedSourceSeen = true ∨ c.acceptUnseenGate = true
          · by_cases h3 : ok = true
            · have hn : ¬(sim.rule ≠ c.rule ∨ planMaxAge < now - sim.at_) := by omega
              have hb : (!sim.allowedSourceSeen && !c.acceptUnseenGate) = false := by
                rcases h2 with e | e <;> simp [e]
              refine ⟨sim, rfl, h1.1, h1.2, h2, ?_⟩
              simp [handle, ha, hs, hc, hf, hn, hb, h3]
            · have hn : ¬(sim.rule ≠ c.rule ∨ planMaxAge < now - sim.at_) := by omega
              have hb : (!sim.allowedSourceSeen && !c.acceptUnseenGate) = false := by
                rcases h2 with e | e <;> simp [e]
              simp [handle, ha, hs, hc, hf, hn, hb, h3] at h
          · have hb : (!sim.allowedSourceSeen && !c.acceptUnseenGate) = true := by
              cases e1 : sim.allowedSourceSeen <;> cases e2 : c.acceptUnseenGate <;> simp_all
            have hn : ¬(sim.rule ≠ c.rule ∨ planMaxAge < now - sim.at_) := by omega
            simp [handle, ha, hs, hc, hf, hn, hb] at h
        · have hn : (sim.rule ≠ c.rule ∨ planMaxAge < now - sim.at_) := by omega
          simp [handle, ha, hs, hc, hf, hn] at h
    · simp [handle, ha, hs] at h
  · simp at ha; simp [handle, ha] at h

/-- BK-N113: `simulate`, `confirm` e `remove` nunca criam um bloqueio onde não havia regra. -/
theorem only_apply_creates_rule (hc : c.action ≠ .apply) (hn : s.active = none) :
    (handle pol s c now ok seen ph rok).1.active = none := by
  unfold handle
  cases hact : c.action <;> simp_all
  all_goals (repeat' split) <;> simp_all

/-- P-B: `apply` que falha no backend não deixa a porta sem a regra confirmada que já existia, desde que o
backend a reinstale. -/
theorem failed_apply_restores_confirmed {sim : Sim} {r : Nat} (ha : authentic pol s c now = true)
    (hs : c.inScope = true) (hc : c.action = .apply) (hf : findSim s.sims c.planHash = some sim)
    (h1 : sim.rule = c.rule) (h2 : now - sim.at_ ≤ planMaxAge)
    (h3 : sim.allowedSourceSeen = true ∨ c.acceptUnseenGate = true) (hb : confirmedBase s.active = some r) :
    (handle pol s c now false seen ph true).1.active = some ⟨r, 0, true, none⟩ := by
  have hn : ¬(sim.rule ≠ c.rule ∨ planMaxAge < now - sim.at_) := by omega
  have hg : (!sim.allowedSourceSeen && !c.acceptUnseenGate) = false := by
    rcases h3 with e | e <;> simp [e]
  simp [handle, ha, hs, hc, hf, hn, hg, hb, restore]

/-- P-C: `confirm` de uma provisória depois da janela é recusado e a provisória sai na hora; o que fica na
porta é a confirmada anterior ou nada. -/
theorem late_confirm_refused_and_rolled_back {a : Active} (hau : authentic pol s c now = true)
    (hs : c.inScope = true) (hc : c.action = .confirm) (ha : s.active = some a) (hr : a.rule = c.rule)
    (hp : a.confirmed = false) (hlate : a.confirmBy < now) :
    (handle pol s c now ok seen ph rok).2 = .refused ∧
      ∀ b, (handle pol s c now ok seen ph rok).1.active = some b → b.confirmed = true := by
  have e : handle pol s c now ok seen ph rok =
      (restore { s with lastSeq := c.seq, seen := c.id :: s.seen } a.previous rok, .refused) := by
    simp [handle, hau, hs, hc, ha, hr, hp, hlate]
  rw [e]
  exact ⟨rfl, fun b hb => restore_never_provisional _ _ _ hb⟩

/-- Um `confirm` repetido sobre regra já confirmada é aceito e não muda a regra, em qualquer momento. -/
theorem confirm_on_confirmed_keeps_rule {a : Active} (hau : authentic pol s c now = true)
    (hs : c.inScope = true) (hc : c.action = .confirm) (ha : s.active = some a) (hr : a.rule = c.rule)
    (hp : a.confirmed = true) :
    (handle pol s c now ok seen ph rok).2 = .ok ∧ (handle pol s c now ok seen ph rok).1.active = some a := by
  simp [handle, hau, hs, hc, ha, hr, hp]

/-- `confirm` dentro da janela confirma a provisória e solta a anterior. -/
theorem timely_confirm_confirms {a : Active} (hau : authentic pol s c now = true)
    (hs : c.inScope = true) (hc : c.action = .confirm) (ha : s.active = some a) (hr : a.rule = c.rule)
    (hp : a.confirmed = false) (hin : now ≤ a.confirmBy) :
    (handle pol s c now ok seen ph rok).1.active = some { a with confirmed := true, previous := none } := by
  have : ¬ a.confirmBy < now := by omega
  simp [handle, hau, hs, hc, ha, hr, hp, this]

/-- BK-N117: no primeiro ciclo depois da janela, uma regra provisória sai; fica a confirmada anterior ou nada. -/
theorem unconfirmed_rule_rolled_back {a : Active} (ha : s.active = some a) (hc : a.confirmed = false)
    (hlate : a.confirmBy < now) (healthy : Bool) :
    (tick s now healthy rok).active = (restore s a.previous rok).active ∧
      ∀ b, (tick s now healthy rok).active = some b → b.confirmed = true := by
  have e : tick s now healthy rok = restore s a.previous rok := by simp [tick, ha, hc, hlate]
  rw [e]
  exact ⟨rfl, fun b hb => restore_never_provisional _ _ _ hb⟩

/-- P-B no ciclo: a provisória vencida devolve a porta à regra confirmada que substituiu. -/
theorem rollback_restores_previous {a : Active} {r : Nat} (ha : s.active = some a) (hc : a.confirmed = false)
    (hlate : a.confirmBy < now) (hp : a.previous = some r) (healthy : Bool) :
    (tick s now healthy true).active = some ⟨r, 0, true, none⟩ := by
  simp [tick, ha, hc, hlate, hp, restore]

/-- Depois de um ciclo, nenhuma regra provisória com a janela vencida continua de pé. -/
theorem no_provisional_rule_past_window (healthy : Bool) {a : Active} (h : (tick s now healthy rok).active = some a)
    (hc : a.confirmed = false) : now ≤ a.confirmBy := by
  unfold tick at h
  cases hs : s.active with
  | none => simp [hs] at h
  | some b =>
    rw [hs] at h
    by_cases hb : b.confirmed = true
    · have : b = a := by
        by_cases hh : healthy = true <;> by_cases hf : healthFailures ≤ s.fails + 1 <;> simp_all
      subst this; simp [hb] at hc
    · by_cases hl : b.confirmBy < now
      · simp [hb, hl] at h
        have := restore_never_provisional _ _ _ h
        simp [hc] at this
      · simp [hb, hl, hs] at h; subst h; omega

/-- BK-N118: três ciclos seguidos sem saúde removem a regra confirmada. -/
theorem three_health_failures_remove {a : Active} (ha : s.active = some a) (hc : a.confirmed = true) (hf : s.fails = 0)
    (t1 t2 t3 : Nat) : (tick (tick (tick s t1 false rok) t2 false rok) t3 false rok).active = none := by
  have e1 : tick s t1 false rok = { s with fails := 1 } := by simp [tick, ha, hc, hf, healthFailures]
  rw [e1]
  have e2 : tick { s with fails := 1 } t2 false rok = { s with fails := 2 } := by simp [tick, ha, hc, healthFailures]
  rw [e2]
  simp [tick, ha, hc, healthFailures]

/-- Um ciclo saudável zera a contagem de falhas: só falhas seguidas contam. -/
theorem healthy_tick_resets_failures {a : Active} (ha : s.active = some a) (hc : a.confirmed = true) :
    (tick s now true rok).fails = 0 ∧ (tick s now true rok).active = s.active := by
  simp [tick, ha, hc]

/-- BK-N120: ao reiniciar, uma regra provisória nunca volta; o que fica é regra confirmada. -/
theorem start_drops_provisional {a : Active} (ha : (start s rok).active = some a) : a.confirmed = true := by
  unfold start at ha
  cases hs : s.active with
  | none => simp [hs] at ha
  | some b =>
    simp only [hs] at ha
    split at ha
    · rename_i hb; rw [hs] at ha; cases ha; exact hb
    · exact restore_never_provisional _ _ _ ha

theorem start_keeps_confirmed {a : Active} (ha : s.active = some a) (hc : a.confirmed = true) : start s rok = s := by
  simp [start, ha, hc]

/-- BK-N122: `clear` local remove a regra, ativa ou não. -/
theorem clear_removes_rule : (clear s).active = none := rfl

end

end PossessioFormal.Suite.Fence
