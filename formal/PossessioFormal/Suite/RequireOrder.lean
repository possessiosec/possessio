-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Ordem de força do `require` (control-plane-sync §5.1, BK-O11a)

`Sync.lean` recebe pronto o veredito "esta mudança afrouxa". Uma parte desse veredito é a comparação do `require`
da rota nova com o da antiga (`stronger` em `go/cpsync/loosen.go`): se a nova não é ao menos tão forte, a mudança
pede a segunda assinatura. Este modelo dá um significado à comparação e prova que ela coincide com ele.

O significado: cada `require` aceita um conjunto de apresentações, e uma apresentação é o que o pedido traz de prova
de posse (`dpop`: prova DPoP do token; `dbsc`: sessão presa ao aparelho; `device`: certificado do aparelho cadastrado;
`certBound`: token preso ao certificado, RFC 8705). A rota nova é ao menos tão forte quanto a antiga quando tudo o que
ela aceita a antiga também aceitava.

`strongerBefore` é a comparação como estava: tratava `dbsc-or-dpop` como piso de tudo, e por isso dizia que trocar
`dbsc-or-dpop` por `mtls` ou por `dpop-or-mtls` não afrouxa, embora a rota nova aceite um token preso ao certificado
sem DPoP nem sessão, que a antiga recusava (`before_misses_cert_only`). `stronger` é a corrigida.
-/
namespace PossessioFormal.Suite.RequireOrder

inductive Req where
  | dbscOrDpop | dpop | dbsc | dpopDevice | dpopDeviceMtls | mtls | dpopOrMtls
  deriving DecidableEq, Repr

structure Pres where
  dpop : Bool
  dbsc : Bool
  device : Bool
  certBound : Bool
  deriving DecidableEq, Repr

def accepts : Req → Pres → Bool
  | .dbscOrDpop, p => p.dbsc || p.dpop
  | .dpop, p => p.dpop
  | .dbsc, p => p.dbsc
  | .dpopDevice, p => p.dpop && p.device
  | .dpopDeviceMtls, p => p.dpop && p.device && p.certBound
  | .mtls, p => p.certBound
  | .dpopOrMtls, p => p.dpop || p.certBound

/-- `requireRank` do código: a cadeia que se compara por número. -/
def rank : Req → Option Nat
  | .dbscOrDpop => some 0
  | .dpop => some 1
  | .dpopDevice => some 2
  | .dpopDeviceMtls => some 3
  | _ => none

def byRank (n o : Req) : Bool :=
  match rank n, rank o with
  | some rn, some ro => decide (ro ≤ rn)
  | _, _ => false

/-- A comparação como estava antes da correção. -/
def strongerBefore (n o : Req) : Bool :=
  if n = o ∨ o = .dbscOrDpop then true
  else if o = .dpopOrMtls then decide (n = .dpop ∨ n = .mtls ∨ n = .dpopDevice ∨ n = .dpopDeviceMtls)
  else if o = .mtls then decide (n = .dpopDeviceMtls)
  else if n = .mtls ∨ n = .dpopOrMtls then false
  else byRank n o

/-- `stronger` em `go/cpsync/loosen.go`: a rota nova (`n`) é ao menos tão forte quanto a antiga (`o`). -/
def stronger (n o : Req) : Bool :=
  if n = o then true
  else if o = .dbscOrDpop then decide (n = .dbsc ∨ n = .dpop ∨ n = .dpopDevice ∨ n = .dpopDeviceMtls)
  else if o = .dpopOrMtls then decide (n = .dpop ∨ n = .mtls ∨ n = .dpopDevice ∨ n = .dpopDeviceMtls)
  else if o = .mtls then decide (n = .dpopDeviceMtls)
  else if n = .mtls ∨ n = .dpopOrMtls then false
  else byRank n o

def bools : List Bool := [false, true]

/-- Todas as apresentações. -/
def allPres : List Pres :=
  bools.flatMap fun a => bools.flatMap fun b => bools.flatMap fun c => bools.map fun d =>
    { dpop := a, dbsc := b, device := c, certBound := d }

theorem allPres_complete (p : Pres) : p ∈ allPres := by
  obtain ⟨a, b, c, d⟩ := p
  cases a <;> cases b <;> cases c <;> cases d <;> decide

/-- Tudo o que `n` aceita, `o` aceita. -/
def includes (n o : Req) : Bool := allPres.all fun p => !accepts n p || accepts o p

theorem includes_sound {n o : Req} (h : includes n o = true) (p : Pres) (hn : accepts n p = true) :
    accepts o p = true := by
  have := (List.all_eq_true.mp h) p (allPres_complete p)
  simpa [hn] using this

theorem includes_complete {n o : Req} (h : ∀ p, accepts n p = true → accepts o p = true) : includes n o = true := by
  apply List.all_eq_true.mpr
  intro p _
  cases hn : accepts n p
  · simp
  · simp [h p hn]

/-- A comparação corrigida é exatamente a inclusão do que se aceita, nos 49 pares. -/
theorem stronger_eq_includes (n o : Req) : stronger n o = includes n o := by
  cases n <;> cases o <;> decide

/-- Quando o código diz "ao menos tão forte", nenhuma apresentação recusada antes passa a ser aceita. -/
theorem stronger_never_admits_more {n o : Req} (h : stronger n o = true) (p : Pres) (hn : accepts n p = true) :
    accepts o p = true :=
  includes_sound (stronger_eq_includes n o ▸ h) p hn

/-- E quando o código diz que não, há uma apresentação que só a rota nova aceita: a segunda assinatura é pedida só
onde há o que proteger. -/
theorem not_stronger_admits_more {n o : Req} (h : stronger n o = false) :
    ∃ p, accepts n p = true ∧ accepts o p = false := by
  have hi : includes n o = false := stronger_eq_includes n o ▸ h
  have : ¬ ∀ p, accepts n p = true → accepts o p = true := fun hall => by
    have := includes_complete hall
    simp [hi] at this
  rcases Classical.not_forall.mp this with ⟨p, hp⟩
  refine ⟨p, ?_⟩
  cases hn : accepts n p <;> cases ho : accepts o p <;> simp_all

/-- A comparação anterior deixava passar, com uma assinatura só, uma rota que passa a aceitar token preso ao
certificado sem DPoP nem sessão. -/
theorem before_misses_cert_only :
    strongerBefore .mtls .dbscOrDpop = true ∧
    accepts .mtls { dpop := false, dbsc := false, device := false, certBound := true } = true ∧
    accepts .dbscOrDpop { dpop := false, dbsc := false, device := false, certBound := true } = false := by
  decide

/-- As duas comparações só diferem nesses dois pares. -/
theorem before_differs_only_there (n o : Req) :
    strongerBefore n o ≠ stronger n o ↔ (o = .dbscOrDpop ∧ (n = .mtls ∨ n = .dpopOrMtls)) := by
  cases n <;> cases o <;> decide

theorem stronger_refl (n : Req) : stronger n n = true := by cases n <;> decide

theorem stronger_trans {a b c : Req} (hab : stronger a b = true) (hbc : stronger b c = true) : stronger a c = true := by
  revert hab hbc
  cases a <;> cases b <;> cases c <;> decide

end PossessioFormal.Suite.RequireOrder
