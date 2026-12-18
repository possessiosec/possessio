-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
/-!
# Perfil de servidor de recursos de nível financeiro (S-0063, BK-FP01..FP09, ST-880..ST-886)

Modelo de `go/gate/conformance.go` e dos passos 1 a 4 de `decide` num caminho coberto por `conformance`, sem a
criptografia (cada verificação é só "confere" ou "não confere"):

* o vínculo: token com `jkt` exige a prova DPoP, com `x5t#S256` exige o certificado, e as rotas de token não aceitam
  token sem `cnf` (BK-FP03);
* o perfil: modo sempre `enforce`, exigência de rota que prende o token, algoritmo do perfil, vida do token e
  `x-fapi-interaction-id` no FAPI-BR (BK-FP04..FP08);
* a ordem do sync (`cpsync.stronger`) com `mtls` e `dpop-or-mtls`.
-/
namespace PossessioFormal.Suite.FapiProfile

inductive Profile | fapi2 | ofb
  deriving DecidableEq

inductive Require | dpop | dpopDevice | dpopDeviceMtls | mtls | dpopOrMtls | dbsc | dbscOrDpop
  deriving DecidableEq

inductive Mode | enforce | monitor | off
  deriving DecidableEq

inductive Alg | rs256 | ps256 | es256 | eddsa
  deriving DecidableEq

/-- O `cnf` do token verificado. -/
structure Cnf where
  jkt : Bool
  x5t : Bool

/-- O pedido como o gate o vê depois de conferir cada peça. -/
structure Req where
  cnf : Cnf
  proofOk : Bool     -- prova DPoP válida e da chave do `jkt`
  certOk : Bool      -- certificado presente e igual ao `x5t#S256`
  dpopSent : Bool    -- cabeçalho DPoP ou esquema DPoP no pedido
  alg : Alg
  lifeOk : Bool      -- `iat` e `exp` presentes e `exp - iat` até 900 s
  idPresent : Bool
  idWellFormed : Bool

def profileAlg : Profile → Alg → Bool
  | .fapi2, .ps256 | .fapi2, .es256 | .fapi2, .eddsa => true
  | .ofb, .ps256 => true
  | _, _ => false

def profileRequire : Profile → Require → Bool
  | .fapi2, .dpop | .fapi2, .dpopDevice | .fapi2, .dpopDeviceMtls | .fapi2, .mtls | .fapi2, .dpopOrMtls => true
  | .ofb, .mtls | .ofb, .dpopDeviceMtls => true
  | _, _ => false

/-- Na `dpop-or-mtls`, quem manda DPoP segue o caminho DPoP; na `mtls`, nunca. -/
def wantsDpop (r : Require) (q : Req) : Bool :=
  match r with
  | .mtls => false
  | .dpopOrMtls => q.dpopSent
  | _ => true

/-- A exigência da rota de token sobre o `cnf` (passo 4 de `decide`): dpop quer `jkt`, mtls quer `x5t#S256`,
dpop-or-mtls quer o do caminho escolhido (no DPoP, qualquer um dos dois), as de aparelho querem algum. -/
def routeOk : Require → Req → Bool
  | .mtls, q => q.cnf.x5t
  | .dpopOrMtls, q => if q.dpopSent then q.cnf.jkt || q.cnf.x5t else q.cnf.x5t
  | .dpop, q => q.cnf.jkt
  | _, q => q.cnf.jkt || q.cnf.x5t

def certRequired : Require → Bool
  | .mtls | .dpopDeviceMtls => true
  | _ => false

/-- O vínculo do token (`server.CheckTokenBinding`), a prova no caminho DPoP e o certificado nas rotas que o exigem. -/
def bindingOk (r : Require) (q : Req) : Bool :=
  (!q.cnf.jkt || (q.dpopSent && q.proofOk)) && (!q.cnf.x5t || q.certOk) && routeOk r q &&
    (!wantsDpop r q || q.proofOk) && (!certRequired r || q.certOk)

/-- O modo efetivo: caminho do perfil é sempre `enforce` (BK-FP05). -/
def effectiveMode (inProfile : Bool) (m : Mode) : Mode := if inProfile then .enforce else m

/-- O x-fapi-interaction-id (BK-FP08). -/
def interactionOk (p : Profile) (q : Req) : Bool :=
  (!q.idPresent || q.idWellFormed) && (p != .ofb || q.idPresent)

/-- A decisão num caminho do perfil: passa só se tudo confere; o modo da rota não entra. -/
def allow (p : Profile) (r : Require) (_m : Mode) (q : Req) : Bool :=
  interactionOk p q && profileRequire p r && bindingOk r q && profileAlg p q.alg && (p != .ofb || q.lifeOk)

/-- O modo da rota não muda nada num caminho do perfil (ST-886). -/
theorem mode_irrelevant (p : Profile) (r : Require) (m m' : Mode) (q : Req) : allow p r m q = allow p r m' q := rfl

theorem effective_mode_enforce (m : Mode) : effectiveMode true m = .enforce := rfl

/-- Token ao portador (sem `cnf`) nunca passa num caminho do perfil, em perfil, rota e modo nenhum (FAPI 2.0 §5.3.4
item 5, ST-882). -/
theorem bearer_never_allowed (p : Profile) (r : Require) (m : Mode) (q : Req)
    (h1 : q.cnf.jkt = false) (h2 : q.cnf.x5t = false) : allow p r m q = false := by
  cases p <;> cases r <;> cases hd : q.dpopSent <;> simp [allow, bindingOk, routeOk, profileRequire, wantsDpop, h1, h2, hd]

/-- Token preso a uma chave DPoP não passa sem a prova dela, mesmo com certificado (ST-883). -/
theorem jkt_needs_proof (p : Profile) (r : Require) (m : Mode) (q : Req)
    (h : q.cnf.jkt = true) (hp : q.proofOk = false) : allow p r m q = false := by
  cases p <;> cases r <;> simp [allow, bindingOk, h, hp]

/-- Token preso ao certificado não passa sem o certificado que casa (ST-883). -/
theorem x5t_needs_cert (p : Profile) (r : Require) (m : Mode) (q : Req)
    (h : q.cnf.x5t = true) (hc : q.certOk = false) : allow p r m q = false := by
  cases p <;> cases r <;> simp [allow, bindingOk, h, hc]

/-- Algoritmo fora do perfil não passa: RS256 em nenhum, e no FAPI-BR só PS256 (ST-881). -/
theorem rs256_never (p : Profile) (r : Require) (m : Mode) (q : Req) (h : q.alg = .rs256) : allow p r m q = false := by
  cases p <;> simp [allow, profileAlg, h]

theorem ofb_only_ps256 (r : Require) (m : Mode) (q : Req) (h : allow .ofb r m q = true) : q.alg = .ps256 := by
  cases ha : q.alg <;> simp_all [allow, profileAlg]

/-- No FAPI-BR o pedido sem x-fapi-interaction-id e o token de vida longa não passam (ST-885). -/
theorem ofb_needs_interaction (r : Require) (m : Mode) (q : Req) (h : q.idPresent = false) : allow .ofb r m q = false := by
  simp [allow, interactionOk, h]

theorem ofb_needs_lifetime (r : Require) (m : Mode) (q : Req) (h : q.lifeOk = false) : allow .ofb r m q = false := by
  simp [allow, h]

/-- id mal formado nunca passa, em perfil nenhum (ST-884). -/
theorem malformed_interaction_refused (p : Profile) (r : Require) (m : Mode) (q : Req)
    (h1 : q.idPresent = true) (h2 : q.idWellFormed = false) : allow p r m q = false := by
  simp [allow, interactionOk, h1, h2]

/-- No FAPI-BR o caminho é sempre o do certificado: nenhuma rota aceita ali deixa passar sem ele. -/
theorem ofb_needs_certificate (r : Require) (m : Mode) (q : Req) (h : q.certOk = false) : allow .ofb r m q = false := by
  cases r <;> simp [allow, profileRequire, bindingOk, certRequired, h]

/-- Rota de sessão (DBSC) nunca serve caminho do perfil (ST-880). -/
theorem session_route_refused (p : Profile) (m : Mode) (q : Req) :
    allow p .dbsc m q = false ∧ allow p .dbscOrDpop m q = false := by
  cases p <;> simp [allow, profileRequire]

/-- O pedido conforme passa: o perfil não recusa quem cumpre (mtls no FAPI-BR, dpop-or-mtls pelos dois caminhos no
FAPI 2.0). -/
theorem conforming_ofb_allowed (m : Mode) :
    allow .ofb .mtls m ⟨⟨false, true⟩, false, true, false, .ps256, true, true, true⟩ = true := rfl

theorem conforming_fapi2_cert_allowed (m : Mode) :
    allow .fapi2 .dpopOrMtls m ⟨⟨false, true⟩, false, true, false, .es256, false, false, false⟩ = true := rfl

theorem conforming_fapi2_dpop_allowed (m : Mode) :
    allow .fapi2 .dpopOrMtls m ⟨⟨true, false⟩, true, false, true, .eddsa, false, false, false⟩ = true := rfl

/-! ## Ordem do sync (`cpsync.stronger`) -/

def stronger : Require → Require → Bool
  | n, o => if n = o then true else match o, n with
    | .dbscOrDpop, _ => true
    | .dpopOrMtls, .dpop | .dpopOrMtls, .mtls | .dpopOrMtls, .dpopDevice | .dpopOrMtls, .dpopDeviceMtls => true
    | .mtls, .dpopDeviceMtls => true
    | .dpop, .dpopDevice | .dpop, .dpopDeviceMtls | .dpopDevice, .dpopDeviceMtls => true
    | _, _ => false

/-- Trocar mtls por dpop (ou o contrário) não é endurecer: o sync trata como afrouxar. -/
theorem mtls_dpop_incomparable : stronger .mtls .dpop = false ∧ stronger .dpop .mtls = false := by decide

/-- dpop-or-mtls é mais fraco que cada um dos dois: o bundle que troca mtls por dpop-or-mtls afrouxa. -/
theorem either_weaker : stronger .dpopOrMtls .mtls = false ∧ stronger .dpopOrMtls .dpop = false ∧
    stronger .mtls .dpopOrMtls = true ∧ stronger .dpop .dpopOrMtls = true := by decide

/-- A ordem é transitiva: uma sequência de bundles que só endurecem nunca afrouxa no total. -/
theorem stronger_trans (a b c : Require) (h1 : stronger a b = true) (h2 : stronger b c = true) :
    stronger a c = true := by
  cases a <;> cases b <;> cases c <;> simp_all [stronger]

end PossessioFormal.Suite.FapiProfile
