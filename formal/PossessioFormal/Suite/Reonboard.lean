-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Política de aparelho do re-onboarding (S-0061, reonboard.md BK-O18, BK-O56..O59, BK-O64..O68, BK-O75)

Espelha `go/reonboard/correlation.go` e `device.go`. A política tem o tipo de cardinalidade, os tetos, o modo,
a regra "um aparelho, uma conta" e o DBSC exigido do navegador; cada um vira um posto numérico do mais frouxo
ao mais apertado (o tipo e os tetos crescem para o lado frouxo). Mudar a política com uma só assinatura só
aperta; o DBSC vem exigido por padrão e desligar é afrouxar. O pedido de um aparelho desviado nunca chega à
aplicação, e o sinal S6 desvia só a chave nova, nunca a do dono.
-/
namespace PossessioFormal.Suite.Reonboard

inductive Lock | off | underAttack | always
  deriving DecidableEq, Repr

def Lock.rank : Lock → Nat
  | .off => 0 | .underAttack => 1 | .always => 2

inductive DbscMode | required | off
  deriving DecidableEq, Repr

def DbscMode.rank : DbscMode → Nat
  | .off => 0 | .required => 1

structure Policy where
  /-- one_to_one = 0, one_to_many = 1, many_to_many = 2 (maior é mais frouxo) -/
  kind : Nat
  passkeyCap : Nat
  accountCap : Nat
  /-- enforce = 2, monitor = 1, off = 0 (menor é mais frouxo) -/
  mode : Nat
  lock : Lock
  dbsc : DbscMode

/-- O padrão: one_to_many, 5 passkeys, 1 conta, enforce, regra do aparelho desligada, DBSC exigido. -/
def default : Policy := { kind := 1, passkeyCap := 5, accountCap := 1, mode := 2, lock := .off, dbsc := .required }

def locked (p : Policy) (paranoid : Bool) : Bool :=
  p.lock == .always || (p.lock == .underAttack && paranoid)

/-- O navegador precisa de DBSC em toda rota protegida (BK-O70, BK-O57, BK-O75). -/
def strict (p : Policy) (paranoid : Bool) : Bool :=
  p.dbsc == .required || paranoid || locked p paranoid

def loosens (old next : Policy) : Bool :=
  decide (old.kind < next.kind) || decide (old.passkeyCap < next.passkeyCap) ||
  decide (old.accountCap < next.accountCap) || decide (next.mode < old.mode) ||
  decide (next.lock.rank < old.lock.rank) || decide (next.dbsc.rank < old.dbsc.rank)

/-- `CheckPolicyChange`: sem assinatura recusa; afrouxar sem a segunda assinatura local recusa. -/
def accepts (old next : Policy) (signers : Nat) (twoParty : Bool) : Bool :=
  decide (0 < signers) && (!loosens old next || twoParty)

theorem dbsc_required_by_default : strict default false = true := by
  simp [strict, default]

theorem under_attack_locks_in_paranoia (p : Policy) (h : p.lock = .underAttack) : locked p true = true := by
  simp [locked, h]

theorem paranoia_always_strict (p : Policy) : strict p true = true := by
  simp [strict]

theorem locked_is_strict (p : Policy) (paranoid : Bool) (h : locked p paranoid = true) : strict p paranoid = true := by
  simp [strict, h]

theorem one_signature_only_tightens (old next : Policy) (n : Nat) (h : accepts old next n false = true) :
    loosens old next = false := by
  simp only [accepts, Bool.and_eq_true, Bool.or_false, Bool.not_eq_true'] at h
  exact h.2

theorem one_signature_keeps_dbsc_and_lock (old next : Policy) (n : Nat) (h : accepts old next n false = true) :
    old.dbsc.rank ≤ next.dbsc.rank ∧ old.lock.rank ≤ next.lock.rank := by
  have hl := one_signature_only_tightens old next n h
  simp only [loosens, Bool.or_eq_false_iff, decide_eq_false_iff_not, Nat.not_lt] at hl
  exact ⟨hl.2, hl.1.2⟩

theorem dbsc_off_needs_second_signature (old next : Policy) (n : Nat)
    (ho : old.dbsc = .required) (hn : next.dbsc = .off) : accepts old next n false = false := by
  have : loosens old next = true := by simp [loosens, ho, hn, DbscMode.rank]
  simp [accepts, this]

/-! ## Desvio para o engano (BK-O64, BK-O65) -/

inductive Outcome | forward | divert | refuse
  deriving DecidableEq, Repr

structure Req where
  dbsc : Option String
  passkeyRoute : Bool
  device : Bool

/-- A ordem do `Handle`: o aparelho desviado (fora das rotas da passkey e do aparelho nativo) só vê o engano;
sem DBSC em postura estrita, recusa; o resto segue para a decisão normal, aqui `forward`. -/
def handle (diverted : String → Bool) (strictNow : Bool) (r : Req) : Outcome :=
  if !r.device && !r.passkeyRoute && (match r.dbsc with | some k => diverted k | none => false) then .divert
  else if strictNow && r.dbsc.isNone && !r.device then .refuse
  else .forward

theorem diverted_never_forwards (diverted : String → Bool) (s : Bool) (r : Req) (k : String)
    (hk : r.dbsc = some k) (hd : diverted k = true) (hdev : r.device = false) (hp : r.passkeyRoute = false) :
    handle diverted s r = .divert := by
  simp [handle, hk, hd, hdev, hp]

theorem strict_without_dbsc_never_forwards (diverted : String → Bool) (r : Req)
    (hn : r.dbsc = none) (hdev : r.device = false) : handle diverted true r ≠ .forward := by
  by_cases hp : r.passkeyRoute <;> simp [handle, hn, hdev, hp]

/-- S6: a sessão de passkey do dono aparece sob outra chave; só a chave nova entra no desvio. -/
def s6Divert (owner presented : String) : List String :=
  if presented == owner then [] else [presented]

theorem s6_never_diverts_owner (owner presented : String) : owner ∉ s6Divert owner presented := by
  by_cases h : presented = owner
  · simp [s6Divert, h]
  · simp [s6Divert, h]
    exact fun e => h e.symm

/-! ## Conjunto de contas, liberações e presunção (BK-O59, BK-O67, BK-O68)

`reach` em `device.go`: conta do conjunto entra; fora dele, só com uma liberação que ainda tem vaga; sem ela, o
aparelho vai para o engano. A ligação (passkey 0, aparelho 1, os dois 2), a presunção em dias e as liberações
completam a política; voltar a ligação, encurtar a presunção ou criar ou alargar uma liberação é afrouxar. -/

structure Grant where
  id : Nat
  accounts : Nat
  expires : Nat
  deriving DecidableEq, Repr

structure SetPolicy where
  binding : Nat
  presumeDays : Nat
  grants : List Grant

/-- `g` já estava coberta por uma liberação de mesmo id, com tantas ou mais contas e até depois. -/
def covered (old : List Grant) (g : Grant) : Bool :=
  old.any fun o => o.id == g.id && decide (g.accounts ≤ o.accounts) && decide (g.expires ≤ o.expires)

def setLoosens (old next : SetPolicy) : Bool :=
  decide (next.binding < old.binding) || decide (next.presumeDays < old.presumeDays) ||
  next.grants.any (fun g => !covered old.grants g)

def setAccepts (old next : SetPolicy) (signers : Nat) (twoParty : Bool) : Bool :=
  decide (0 < signers) && (!setLoosens old next || twoParty)

theorem new_grant_needs_second_signature (old next : SetPolicy) (n : Nat) (g : Grant)
    (hg : g ∈ next.grants) (hn : covered old.grants g = false) : setAccepts old next n false = false := by
  have : setLoosens old next = true := by
    simp only [setLoosens, Bool.or_eq_true, List.any_eq_true]
    exact Or.inr ⟨g, hg, by simp [hn]⟩
  simp [setAccepts, this]

theorem removing_grants_tightens (p : SetPolicy) : setLoosens p { p with grants := [] } = false := by
  simp [setLoosens]

inductive Reach | allow | pending | divert
  deriving DecidableEq, Repr

/-- `inSet`: a conta está no conjunto (já presumida ou confirmada); `recent`: gravada há menos que a presunção, sob
ataque; `slot`: uma liberação em vigor cobre o sujeito e ainda tem vaga. -/
def reach (inSet recent slot : Bool) : Reach :=
  if inSet then (if recent then .pending else .allow) else if slot then .allow else .divert

theorem outside_set_without_grant_diverts (recent : Bool) : reach false recent false = .divert := by
  simp [reach]

theorem outside_set_never_forwards_without_grant (recent : Bool) : reach false recent false ≠ .allow := by
  simp [reach]

/-- `presumed` em `device.go`: confirmada pelo código do e-mail, ou primeiro login há pelo menos `presumeDays`. -/
def presumed (now first presumeDays : Nat) (confirmed : Bool) : Bool :=
  confirmed || decide (first + presumeDays * 86400 ≤ now)

theorem recent_login_not_presumed (now first d : Nat) (hd : 30 ≤ d) (h : now < first + 30 * 86400) :
    presumed now first d false = false := by
  have hm : 30 * 86400 ≤ d * 86400 := Nat.mul_le_mul_right _ hd
  simp only [presumed, Bool.false_or, decide_eq_false_iff_not, Nat.not_le]
  exact Nat.lt_of_lt_of_le h (Nat.add_le_add_left hm first)

theorem old_login_presumed (now first : Nat) (h : first + 30 * 86400 ≤ now) : presumed now first 30 false = true := by
  simp only [presumed, Bool.false_or, decide_eq_true_eq]
  exact h

end PossessioFormal.Suite.Reonboard
