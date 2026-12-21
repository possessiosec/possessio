-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal.Suite.Gate

/-!
# O gate inteiro: uma função de decisão para todos os passos

`Suite/Gate.lean` modela regras do gate uma a uma (o modo, o vínculo ao aparelho, as rotas sem aparelho, a rota
mista). Este arquivo modela a decisão inteira de `Gate.decide` (`go/gate/gate.go`), do caminho ambíguo ao corpo
não inspecionado, como UMA função: `decide : Obs → Outcome`.

A entrada (`Obs`) é o que cada peça do gate diz sobre o pedido, tomada em separado e sempre, mesmo quando o gate
não chegaria a consultá-la: a forma dos cabeçalhos, o resultado do validador da prova, da assinatura do token, do
certificado, do vínculo, o que o cadastro responderia para cada chave e cada usuário, o que cada módulo
responderia, o que o cache de replay responderia. A função decide QUAIS dessas respostas contam e em que ORDEM,
que é onde estiveram os defeitos achados nas rodadas de revisão (consulta ao cadastro pulada, recusa antes ou
depois de uma dependência cair).

A ligação com o código é o teste `TestGateFullModel` (`go/gate/full_model_test.go`): para cada pedido dos casos
de contrato e das matrizes, ele observa as peças do gate, grava a observação junto com a decisão do gate, e
`formal/check.ts` roda `lake exe oracle gate-full` sobre o arquivo: tipo da decisão e motivo têm de ser iguais.

Fora deste modelo, por construção: o que cada peça decide por dentro (os validadores têm os próprios modelos),
as extensões e o desafio anti-robô (rodam depois, só restringem), o fluxo do navegador na rota `reonboard` (a
função devolve `browser` e para), e a montagem da asserção.
-/

namespace PossessioFormal.Suite.Full

/-- A exigência da rota (`require` na configuração). -/
inductive Require where
  | dpop | dpopDevice | dpopDeviceMtls | dbsc | dbscOrDpop | reonboard
  deriving DecidableEq, Repr

/-- A forma de um cabeçalho de credencial (`credentialState`). -/
inductive Header where
  | absent | single | other | invalid
  deriving DecidableEq, Repr

/-- O que um módulo de prova (DBSC, passo a mais) responderia. -/
structure ModuleObs where
  boundErr : Bool
  bound : Bool
  evalErr : Bool
  ok : Bool
  reason : String
  challenge : Bool
  deriving Repr

/-- O que as peças do gate dizem sobre um pedido. -/
structure Obs where
  require : Require
  mode : Mode
  stale : Bool
  stepUp : Bool
  pathOk : Bool
  overrideAmbiguous : Bool
  overrideOtherRoute : Bool
  proofHeader : Header
  proofHeaderReason : String
  authState : Header
  authReason : String
  legacyBrowser : Bool
  identitySpelling : Bool
  strayReason : String
  charsetBlock : Bool
  bodyUnknown : Bool
  postOverrideRisk : Bool
  bodyCarry : Bool
  schemeScanFound : Bool
  dbscInstalled : Bool
  dbscInputReason : String
  /-- falha do token sabida só pela forma do `Authorization` ("" se nenhuma) -/
  tokenFailure0 : String
  schemeDpop : Bool
  unverifiedCnf : Bool
  cnfAmbiguous : Bool
  /-- resultado do validador da prova DPoP ("" se conferiu) -/
  proofCheck : String
  /-- "ok", "jwksdown" ou o motivo da recusa do token -/
  tokenVerify : String
  claimsCnf : Bool
  acrOk : Bool
  subVerified : Option String
  subText : String
  unverifiedSub : String
  certFailure : String
  x5t : Bool
  /-- vínculo do token: com as claims verificadas ou não, com a chave da prova ou sem ela -/
  bindVP : String
  bindV : String
  bindUP : String
  bindU : String
  registryUp : Bool
  proofDevFound : Bool
  proofDevActive : Bool
  proofDevSubject : String
  /-- `CheckDevice` para a chave da prova e o usuário do token ("" se conferiu) -/
  checkDevice : String
  /-- a chave lida da prova sem verificar: "unknown", "none", "registered" ou "unregistered" -/
  uProofKey : String
  straySubs : List String
  /-- os de `straySubs` cujo token não foi recusado pela assinatura (forjado, alg, chave que o JWKS no ar não tem) -/
  strayOk : List String
  /-- quantos tokens distintos há fora do `Authorization` -/
  strayTokens : Nat
  /-- a assinatura do token do `Authorization` foi recusada de vez -/
  unverifiedSigRejected : Bool
  withDevice : List String
  dbsc : ModuleObs
  stepUpMod : ModuleObs
  /-- "fresh", "seen" ou "down" -/
  replay : String
  deriving Repr

inductive Kind where
  | allow | monitorAllow | deny | unavailable | challenge | browser
  deriving DecidableEq, Repr

structure Outcome where
  kind : Kind
  reason : String
  deriving DecidableEq, Repr

/-- O estado que `decide` carrega (`eval` no gate): a primeira falha, a primeira dependência fora do ar, o
vínculo sabido e o vínculo que não deu para saber. -/
structure St where
  failure : String := ""
  unavailable : String := ""
  bound : Bool := false
  boundUnknown : Bool := false
  challenge : Bool := false
  deriving Repr

def St.fail (s : St) (r : String) : St := if s.failure == "" then { s with failure := r } else s
def St.down (s : St) (r : String) : St := if s.unavailable == "" then { s with unavailable := r } else s
def St.clean (s : St) : Bool := s.failure == "" && s.unavailable == ""

def maxSubjects : Nat := 8

/-- Teto de tokens distintos fora do `Authorization` cuja assinatura o gate confere (`maxStrayTokens`). -/
def maxStrayTokens : Nat := 8 * maxSubjects

def wantsDpop (o : Obs) : Bool :=
  o.require != .dbsc && !(o.require == .dbscOrDpop && o.proofHeader == .absent)

def hasToken (o : Obs) : Bool := o.authState == .single

def native (o : Obs) : Bool :=
  o.proofHeader == .single || (hasToken o && o.unverifiedCnf) || (hasToken o && o.schemeDpop)

def deviceRoute (o : Obs) : Bool :=
  o.require == .dpopDevice || o.require == .dpopDeviceMtls || o.require == .reonboard

def tokenPath (o : Obs) : Bool := o.require == .dpop || (o.require == .dbscOrDpop && wantsDpop o)

def sessionRoute (o : Obs) : Bool := o.require == .dbsc || o.require == .dbscOrDpop

def dpopInRequire (o : Obs) : Bool :=
  o.require == .dpop || o.require == .dpopDevice || o.require == .dpopDeviceMtls || o.require == .dbscOrDpop

/-- As recusas que não dependem de modo nem de credencial conferida, na ordem do gate. `none`: o pedido segue. -/
def pre (o : Obs) : Option Outcome :=
  if !o.pathOk then some ⟨.deny, "route.PATH_AMBIGUOUS"⟩
  else if o.overrideAmbiguous || o.overrideOtherRoute then some ⟨.deny, "route.METHOD_OVERRIDE"⟩
  else if o.mode == .enforce && o.stale then some ⟨.unavailable, "unavailable.POLICY_STALE"⟩
  else if o.proofHeader == .invalid then some ⟨.deny, o.proofHeaderReason⟩
  else if o.authState == .invalid && !o.legacyBrowser then some ⟨.deny, o.authReason⟩
  else if o.identitySpelling then some ⟨.deny, "header.IDENTITY_SPELLING"⟩
  else if o.charsetBlock then some ⟨.deny, "request.CHARSET_UNKNOWN"⟩
  else if o.postOverrideRisk then some ⟨.deny, "request.BODY_NOT_INSPECTED"⟩
  else if o.schemeScanFound then some ⟨.deny, "token.SCHEME"⟩
  else if o.strayReason != "" && (o.strayReason != "token.QUERY" || o.require != .reonboard) then
    some ⟨.deny, o.strayReason⟩
  else if o.dbscInstalled && o.dbscInputReason != "" then some ⟨.deny, o.dbscInputReason⟩
  else if o.require == .reonboard && !native o then some ⟨.browser, ""⟩
  else none

/-- A prova DPoP conferiu e o gate a usa (passo 1). -/
def proofOk (o : Obs) : Bool := wantsDpop o && o.proofCheck == ""

/-- O token foi verificado pela assinatura (passo 2). -/
def claims (o : Obs) : Bool := hasToken o && o.tokenFailure0 == "" && o.tokenVerify == "ok"

/-- O `cnf` lido sem verificar ainda vale (o token não foi verificado). -/
def unverifiedCnfNow (o : Obs) : Bool := hasToken o && o.unverifiedCnf && !claims o

def tokenCnf (o : Obs) : Bool := if claims o then o.claimsCnf else hasToken o && o.unverifiedCnf

def step1 (o : Obs) (s : St) : St :=
  if wantsDpop o && o.proofCheck != "" then s.fail o.proofCheck else s

def step2 (o : Obs) (s : St) : St :=
  if o.tokenFailure0 != "" then
    if wantsDpop o then s.fail o.tokenFailure0 else s
  else if o.tokenVerify == "ok" then
    let s := { s with bound := o.claimsCnf }
    if !o.acrOk then s.fail "token.ACR" else s
  else if o.tokenVerify == "jwksdown" then s.down "unavailable.JWKS"
  else s.fail o.tokenVerify

def step3 (o : Obs) (s : St) : St :=
  let s := if o.certFailure != "" then s.fail o.certFailure else s
  if o.require == .dpopDeviceMtls && !o.x5t then s.fail "cert.MISSING" else s

def binding (o : Obs) : String :=
  if claims o then (if proofOk o then o.bindVP else o.bindV) else (if proofOk o then o.bindUP else o.bindU)

def isFail (b : String) : Bool := b.startsWith "binding."

def step4 (o : Obs) (s : St) : St :=
  if hasToken o && (claims o || unverifiedCnfNow o) then
    let b := binding o
    if isFail b then s.fail b
    else if claims o && tokenPath o && (b == "BEARER" || b == "MTLS") then s.fail "binding.UNBOUND_TOKEN"
    else s
  else s

/-- O usuário verificado do token. -/
def sub (o : Obs) : Option String := if claims o then o.subVerified else none

def insertSorted (x : String) : List String → List String
  | [] => [x]
  | y :: ys => if x < y then x :: y :: ys else if x == y then y :: ys else y :: insertSorted x ys

/-- Ordenado e sem repetição, como `slices.Compact(slices.Sorted(...))`. -/
def sortDedup (l : List String) : List String := l.foldl (fun acc x => insertSorted x acc) []

def verifiedSubject (o : Obs) (x : String) : Bool :=
  claims o && (o.subVerified == some x || (o.subVerified == none && o.subText != "" && o.subText == x))

/-- Os usuários que o backend pode ler do pedido, antes de ordenar: o do token (verificado ou não), o `sub` que
não é texto, e os de tokens fora do `Authorization`. `device`: o aparelho do usuário verificado já conferiu. -/
def subjectsRaw (o : Obs) (device : Bool) : List String :=
  let observed : List String :=
    match sub o with
    | some x => [x]
    | none => if !claims o && hasToken o && o.unverifiedSub != "" then [o.unverifiedSub] else []
  let text : List String := if (sub o).isNone && claims o && o.subText != "" then [o.subText] else []
  let stray := o.straySubs.filter (fun x => !device || (sub o).isNone || sub o != some x)
  observed ++ text ++ stray

/-- O usuário vai ao cadastro: vem do token verificado, do token do `Authorization` cuja assinatura não foi
recusada, ou de um token de fora cuja assinatura não foi recusada. O sub de um token forjado é texto de quem mandou:
consultá-lo faria do modo relaxado um oráculo de quem tem aparelho. -/
def asked (o : Obs) (x : String) : Bool :=
  verifiedSubject o x || ((sub o).isSome && sub o == some x) ||
  (!claims o && hasToken o && !o.unverifiedSigRejected && o.unverifiedSub != "" && o.unverifiedSub == x) ||
  o.strayOk.contains x

/-- A consulta de um usuário ao cadastro (o corpo do laço do passo 5). `proofDev`: a chave da prova é de um
aparelho achado no cadastro. -/
def subjectStep (o : Obs) (device proofDev : Bool) (s : St) (x : String) : St :=
  if (device && sub o == some x) || (s.bound && verifiedSubject o x) || !asked o x then s
  else if !o.registryUp then { s.down "unavailable.REGISTRY" with boundUnknown := true }
  else if o.withDevice.contains x then
    let s := { s with bound := true }
    if !verifiedSubject o x && (!proofDev || o.proofDevSubject != x) then { s with boundUnknown := true } else s
  else s

/-- A parte do passo 5 que olha a chave da prova. Devolve o estado, se o aparelho do usuário conferiu e se a
chave da prova é de um aparelho achado. -/
def keyStep (o : Obs) (s : St) : St × Bool × Bool :=
  if proofOk o then
    if !o.registryUp then
      let s := s.down "unavailable.REGISTRY"
      (if !s.bound then { s with boundUnknown := true } else s, false, false)
    else
      let (s, device) :=
        if deviceRoute o && (sub o).isSome then
          if o.checkDevice != "" then (s.fail o.checkDevice, false) else (s, true)
        else (s, false)
      let s := if o.proofDevFound && o.proofDevActive then { s with bound := true } else s
      let s := if o.proofDevFound && (sub o).isNone && !claims o && hasToken o && !unverifiedCnfNow o then
        { s with boundUnknown := true } else s
      (s, device, o.proofDevFound)
  else if o.proofHeader == .single then
    if o.uProofKey == "unknown" then ({ s with boundUnknown := true }, false, false)
    else if o.uProofKey == "none" then (s, false, false)
    else if !o.registryUp then ({ s.down "unavailable.REGISTRY" with boundUnknown := true }, false, false)
    else if o.uProofKey == "registered" then ({ s with bound := true }, false, false)
    else (s, false, false)
  else (s, false, false)

/-- O pedido já cumpriu a exigência de uma rota de token: o modo relaxado não tem o que relaxar nele. -/
def settled (o : Obs) (s : St) : Bool := tokenPath o && s.clean

/-- O passo 5 consulta o cadastro: sempre na rota de aparelho; nas outras, só em modo relaxado e só para o
pedido que ainda não cumpriu a exigência. -/
def consults (o : Obs) (s : St) : Bool := deviceRoute o || (o.mode != .enforce && !settled o s)

/-- Passo 5. `none`: usuários demais para conferir, recusa imediata. -/
def step5 (o : Obs) (s : St) : Option St :=
  if consults o s then
    let s := if deviceRoute o && claims o && (sub o).isNone then s.fail "device.NO_SUBJECT" else s
    let (s, device, proofDev) := keyStep o s
    let subjects := sortDedup (subjectsRaw o device)
    if subjects.length > maxSubjects || o.strayTokens > maxStrayTokens then none
    else some (subjects.foldl (subjectStep o device proofDev) s)
  else some s

/-- `Gate.module`: o módulo diz se há vínculo e confere a prova dele. -/
def moduleStep (m : ModuleObs) (s : St) : St :=
  let s := if !m.boundErr && m.bound then { s with bound := true } else s
  if m.boundErr || m.evalErr then { s.down "unavailable.MODULE" with boundUnknown := true }
  else if m.ok then s
  else
    let s := if s.failure == "" && m.challenge then { s with challenge := true } else s
    s.fail m.reason

def step6 (o : Obs) (s : St) : St :=
  let s := if o.require == .dbsc || (o.require == .dbscOrDpop && !wantsDpop o) then moduleStep o.dbsc s else s
  let s := if o.stepUp then moduleStep o.stepUpMod s else s
  if (o.require == .dbscOrDpop && wantsDpop o) || (!sessionRoute o && o.dbscInstalled) then
    if o.dbsc.boundErr then { s.down "unavailable.MODULE" with boundUnknown := true }
    else if o.dbsc.bound then moduleStep o.dbsc s
    else s
  else s

/-- `Gate.verdict` sobre o estado: a regra do modo de `Suite.verdict`. -/
def verdictOf (o : Obs) (s : St) : Verdict :=
  Suite.verdict o.mode { bound := s.bound, proofOk := s.failure == "", depsUp := s.unavailable == "", clientModeHint := none }
    s.boundUnknown (tokenCnf o)

/-- O gate só leva o `jti` ao cache de replay no pedido que passaria e cuja prova conferiu, sem falha nenhuma. -/
def asksReplay (o : Obs) (s : St) : Bool := verdictOf o s == .allow && proofOk o && s.failure == ""

/-- Passo 7: o `jti` gravado só no fim. -/
def step7 (o : Obs) (s : St) : St :=
  if asksReplay o s then
    if o.replay == "down" then s.down "unavailable.REPLAY_CACHE"
    else if o.replay == "seen" then s.fail "proof.JTI"
    else s
  else s

def bodyBlock (o : Obs) : Bool := o.bodyUnknown && o.mode != .enforce && dpopInRequire o && o.bodyCarry

/-- A decisão final a partir do estado. -/
def finish (o : Obs) (s : St) : Outcome :=
  match verdictOf o s with
  | .deny => ⟨if s.challenge then .challenge else .deny, s.failure⟩
  | .unavailable => ⟨.unavailable, s.unavailable⟩
  | .allow =>
    if o.require == .reonboard then ⟨.browser, ""⟩
    else if bodyBlock o && !s.clean then ⟨.deny, "request.BODY_NOT_INSPECTED"⟩
    else ⟨if !s.clean && o.mode == .monitor then .monitorAllow else .allow, if s.failure != "" then s.failure else s.unavailable⟩

/-- O estado inicial: o `cnf` lido sem verificar já conta como vínculo. -/
def initial (o : Obs) : St := { bound := hasToken o && (o.unverifiedCnf || o.cnfAmbiguous) }

/-- O estado depois dos passos 1 a 4. -/
def afterBinding (o : Obs) : St := step4 o (step3 o (step2 o (step1 o (initial o))))

/-- O usuário do token do pedido, como o backend o leria: o verificado, o `sub` que não é texto, ou o lido sem
verificar quando o token não foi verificado. -/
def ownSubject (o : Obs) : String :=
  match sub o with
  | some x => x
  | none => if claims o then o.subText else o.unverifiedSub

/-- Junto do token do pedido veio, fora do `Authorization`, o token de outro usuário: o backend poderia agir como
esse outro, e nada prova posse por ele. Recusado em todo modo, tenha esse outro aparelho ou não (decisão do
mantenedor em 2026-12-09). -/
def foreignSubject (o : Obs) : Bool := hasToken o && o.straySubs.any (fun x => x != ownSubject o)

/-- A decisão do gate. -/
def decide (o : Obs) : Outcome :=
  match pre o with
  | some out => out
  | none =>
    if foreignSubject o then ⟨.deny, "token.FOREIGN_SUBJECT"⟩
    else
      match step5 o (afterBinding o) with
      | none => ⟨.deny, "request.TOO_MANY_TOKENS"⟩
      | some s => let s := step6 o s; finish o (step7 o s)

/-- O gate leva o `jti` da prova ao cache de replay (grava, ou tenta gravar) neste pedido. -/
def replayAsked (o : Obs) : Bool :=
  match pre o with
  | some _ => false
  | none =>
    if foreignSubject o then false
    else
      match step5 o (afterBinding o) with
      | none => false
      | some s => asksReplay o (step6 o s)

/-- O pedido é repassado ao backend. -/
def Outcome.forwards (x : Outcome) : Bool := x.kind == .allow || x.kind == .monitorAllow

end PossessioFormal.Suite.Full
