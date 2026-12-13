-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Guard: patches virtuais só restringem; promoção automática só aperta (BK-G30..G35, BK-G62..G66, S-0014 C)

A decisão segue `Guard.Eval.run`: com a aplicação em `off` tudo passa; um contrato violado em uma rota em
`enforce` recusa; depois, cada patch ativo da rota que casa com a requisição recusa se estiver em `enforce`
(em `monitor` só registra). A rota em `off` desliga o contrato, não os patches (P-E). Um patch que lê o corpo
conta como acerto quando o corpo não pôde ser lido (A1, ST-117): corpo ilegível nunca vira passagem livre. Um patch é só mais um predicado de recusa, então o conjunto de requisições aceitas
com patches está contido no conjunto aceito sem eles, para qualquer patch: a propriedade é estrutural e não
depende de o compilador ter conferido a restrição. A checagem `restrictOnly` do compilador, para limites
numéricos, garante além disso que a restrição pedida cabe dentro da do contrato.

O ciclo de vida só afrouxa de forma pré-aprovada (rebaixamento para `monitor`, nunca `off`), e a promoção
automática nunca alarga um contrato, nunca roda em rota rebaixada há menos de 7 dias e nunca roda sem prontidão.
-/
namespace PossessioFormal.Suite.Guard

inductive GMode where
  | off | monitor | enforce
  deriving DecidableEq, Repr

structure Patch (Req : Type) where
  mode : GMode
  retired : Bool
  /-- mesma aplicação, release e rota (`appliesTo`) -/
  applies : Bool
  /-- o patch confere campos do corpo (JSON ou formulário) -/
  readsBody : Bool
  hits : Req → Bool

/-- O patch casa: confere a requisição, ou precisa do corpo e o corpo não pôde ser lido (A1). -/
def Patch.matches {Req : Type} (p : Patch Req) (bodyOk : Req → Bool) (r : Req) : Bool :=
  (p.readsBody && !bodyOk r) || p.hits r

/-- O patch recusa: ativo, da rota, casa com a requisição e está em `enforce`. -/
def Patch.denies {Req : Type} (p : Patch Req) (bodyOk : Req → Bool) (r : Req) : Bool :=
  !p.retired && p.applies && p.matches bodyOk r && p.mode == .enforce

/-- `true` = a requisição segue para o backend. `bodyOk r` = o corpo foi lido inteiro e decodificado. -/
def allowed {Req : Type} (appMode routeMode : GMode) (contractOk bodyOk : Req → Bool) (ps : List (Patch Req)) (r : Req) : Bool :=
  if appMode = .off then true
  else if routeMode = .enforce ∧ contractOk r = false then false
  else !(ps.any (·.denies bodyOk r))

section
variable {Req : Type} {am rm : GMode} {ok bo : Req → Bool} {ps qs : List (Patch Req)} {r : Req}

/-- BK-G31: acrescentar um patch nunca faz uma requisição recusada passar. -/
theorem patch_only_restricts (p : Patch Req) (h : allowed am rm ok bo (p :: ps) r = true) : allowed am rm ok bo ps r = true := by
  unfold allowed at *
  split <;> simp_all

/-- Para qualquer conjunto de patches: o que passa com mais patches passa com menos. -/
theorem more_patches_accept_less (hsub : ∀ p ∈ ps, p ∈ qs) (h : allowed am rm ok bo qs r = true) :
    allowed am rm ok bo ps r = true := by
  unfold allowed at *
  split
  · rfl
  · rename_i h0
    simp only [h0, ite_false] at h
    split at h
    · simp at h
    · rename_i h1
      simp only [h1, ite_false, Bool.not_eq_true', List.any_eq_false] at h ⊢
      intro p hp; exact h p (hsub p hp)

/-- Com patches, o conjunto aceito está contido no conjunto aceito só com o contrato. -/
theorem patches_never_widen_contract (h : allowed am rm ok bo ps r = true) : allowed am rm ok bo [] r = true :=
  more_patches_accept_less (by simp) h

/-- Patch em `monitor` não recusa nada (BK-G13, BK-G33). -/
theorem monitor_patch_never_denies (p : Patch Req) (hm : p.mode = .monitor) :
    allowed am rm ok bo (p :: ps) r = allowed am rm ok bo ps r := by
  unfold allowed
  have : p.denies bo r = false := by simp [Patch.denies, hm]
  split <;> simp_all

/-- Patch aposentado não tem efeito (BK-G35). -/
theorem retired_patch_is_inert (p : Patch Req) (hr : p.retired = true) :
    allowed am rm ok bo (p :: ps) r = allowed am rm ok bo ps r := by
  unfold allowed
  have : p.denies bo r = false := by simp [Patch.denies, hr]
  split <;> simp_all

/-- Patch ativo em `enforce` que casa com a requisição recusa com o guard ligado, em qualquer modo de rota. -/
theorem enforced_patch_denies (p : Patch Req) (hd : p.denies bo r = true) (ha : am ≠ .off) :
    allowed am rm ok bo (p :: ps) r = false := by
  simp [allowed, ha, hd]

/-- P-E: rota com contrato em `off` continua sob os patches, como se o contrato aceitasse tudo. -/
theorem route_off_keeps_patches (ha : am ≠ .off) :
    allowed am .off ok bo ps r = allowed am .monitor (fun _ => true) bo ps r := by
  simp [allowed, ha]

/-- A1 (ST-117): patch em `enforce` que lê o corpo recusa quando o corpo não pôde ser lido. -/
theorem unreadable_body_denies (p : Patch Req) (ha : am ≠ .off) (hrt : p.retired = false) (hap : p.applies = true)
    (hrb : p.readsBody = true) (hm : p.mode = .enforce) (hb : bo r = false) :
    allowed am rm ok bo (p :: ps) r = false :=
  enforced_patch_denies p (by simp [Patch.denies, Patch.matches, hrt, hap, hrb, hm, hb]) ha

/-- Corolário: se passou com um patch ativo em `enforce` que lê o corpo, o corpo foi lido e o patch não casou. -/
theorem body_patch_pass_needs_body {p : Patch Req} (ha : am ≠ .off) (hrt : p.retired = false) (hap : p.applies = true)
    (hrb : p.readsBody = true) (hm : p.mode = .enforce) (h : allowed am rm ok bo (p :: ps) r = true) :
    bo r = true ∧ p.hits r = false := by
  cases hb : bo r
  · rw [unreadable_body_denies p ha hrt hap hrb hm hb] at h; simp at h
  · cases hh : p.hits r
    · exact ⟨rfl, rfl⟩
    · rw [enforced_patch_denies p (by simp [Patch.denies, Patch.matches, hrt, hap, hm, hh]) ha] at h; simp at h

/-- Em `enforce`, contrato violado recusa, com ou sem patches (BK-G10, BK-G14). -/
theorem contract_violation_denies (ha : am ≠ .off) (hok : ok r = false) : allowed am .enforce ok bo ps r = false := by
  simp [allowed, ha, hok]

end

/-! ## `restrictOnly` para limites numéricos (BK-G31) -/

/-- Limites opcionais (`minimum`, `maximum`, `min_length`, `max_length`, `min_items`, `max_items`). -/
structure Bounds where
  lo : Option Int
  hi : Option Int

def Bounds.accepts (b : Bounds) (v : Int) : Bool :=
  (match b.lo with | some l => decide (l ≤ v) | none => true) && (match b.hi with | some h => decide (v ≤ h) | none => true)

/-- A conferência do compilador: cada limite pedido é igual ou mais estreito que o do contrato. -/
def restrictOnly (base t : Bounds) : Bool :=
  (match base.lo, t.lo with | some bl, some tl => decide (bl ≤ tl) | some _, none => false | none, _ => true) &&
  (match base.hi, t.hi with | some bh, some th => decide (th ≤ bh) | some _, none => false | none, _ => true)

/-- Patch de aperto aprovado pelo compilador: todo valor aceito por ele já era aceito pelo contrato. -/
theorem tighten_within_contract {base t : Bounds} (h : restrictOnly base t = true) {v : Int} (hv : t.accepts v = true) :
    base.accepts v = true := by
  unfold restrictOnly at h
  unfold Bounds.accepts at *
  simp only [Bool.and_eq_true] at h hv ⊢
  obtain ⟨hl, hh⟩ := h
  obtain ⟨vl, vh⟩ := hv
  constructor
  · cases hb : base.lo with
    | none => rfl
    | some bl =>
      rw [hb] at hl
      cases ht : t.lo with
      | none => rw [ht] at hl; simp at hl
      | some tl => rw [ht] at hl vl; simp at hl vl ⊢; omega
  · cases hb : base.hi with
    | none => rfl
    | some bh =>
      rw [hb] at hh
      cases ht : t.hi with
      | none => rw [ht] at hh; simp at hh
      | some th => rw [ht] at hh vh; simp at hh vh ⊢; omega

/-! ## Ciclo de vida do patch (BK-G33..G35) -/

structure Lifecycle where
  mode : GMode
  retired : Bool
  observingSince : Option Nat

def maxBaseline (b : Nat) : Nat := max b 1

/-- BK-G33: pico de recusas (`rate > mult × baseline`) leva a `monitor`. -/
def onRefusalRate (p : Lifecycle) (rate mult baseline : Nat) : Lifecycle :=
  if p.mode ≠ .enforce ∨ p.retired then p
  else if rate ≤ mult * maxBaseline baseline then p
  else { p with mode := .monitor }

/-- BK-G35: aposenta só depois de 14 dias de observação sem nenhum casamento. -/
def retireIfQuiet (p : Lifecycle) (matches_ now : Nat) : Lifecycle :=
  match p.observingSince with
  | none => p
  | some t => if p.retired ∨ now < t + 14 * 86_400 ∨ matches_ > 0 then p else { p with mode := .monitor, retired := true }

/-- BK-G34: vencido, o patch continua valendo; o vencimento só gera alarme. -/
def onExpiry (p : Lifecycle) : Lifecycle := p

theorem demotion_never_turns_off (p : Lifecycle) (rate mult baseline : Nat) :
    (onRefusalRate p rate mult baseline).mode = p.mode ∨ (onRefusalRate p rate mult baseline).mode = .monitor := by
  unfold onRefusalRate
  split
  · left; rfl
  · split
    · left; rfl
    · right; rfl

theorem expired_patch_stays_in_force (p : Lifecycle) : onExpiry p = p := rfl

theorem retire_needs_quiet_window {p : Lifecycle} {m now : Nat} (h : (retireIfQuiet p m now).retired = true)
    (hp : p.retired = false) : m = 0 ∧ ∃ t, p.observingSince = some t ∧ t + 14 * 86_400 ≤ now := by
  unfold retireIfQuiet at h
  cases ho : p.observingSince with
  | none => simp [ho, hp] at h
  | some t =>
    simp only [ho] at h
    split at h
    · simp [hp] at h
    · rename_i hn
      simp only [not_or, Nat.not_lt] at hn
      exact ⟨by omega, t, rfl, hn.2.1⟩

/-! ## Promoção automática (S-0014 C, BK-G62, BK-G65, BK-G66) -/

structure Proposal where
  widens : Bool
  ready : Bool
  /-- o contrato atual ainda é o mesmo de quando a proposta foi feita -/
  fresh : Bool

/-- Fim do bloqueio de 7 dias depois de um rebaixamento automático, se houver. -/
def promote (p : Proposal) (blockedUntil : Option Nat) (now : Nat) : Bool :=
  !p.widens && (match blockedUntil with | some u => decide (u ≤ now) | none => true) && p.ready && p.fresh

def demotionBlock : Nat := 7 * 86_400

theorem widening_never_automatic (p : Proposal) (b : Option Nat) (now : Nat) (h : p.widens = true) :
    promote p b now = false := by
  simp [promote, h]

theorem promotion_needs_readiness {p : Proposal} {b : Option Nat} {now : Nat} (h : promote p b now = true) :
    p.ready = true ∧ p.fresh = true ∧ p.widens = false := by
  simp only [promote, Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.2, h.2, h.1.1.1⟩

theorem no_promotion_within_7_days_of_demotion (p : Proposal) {t now : Nat} (h : now < t + demotionBlock) :
    promote p (some (t + demotionBlock)) now = false := by
  simp only [promote]
  have : decide (t + demotionBlock ≤ now) = false := by simp; omega
  simp [this]

end PossessioFormal.Suite.Guard
