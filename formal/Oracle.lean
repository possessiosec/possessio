-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind
import Lean.Data.Json
open Lean PossessioFormal

/-!
Oráculo: roda as funções de decisão do modelo formal sobre fatos já abstraídos e imprime o veredito.

É a ligação mecânica entre modelo e código (formal/README.md, "Ligação com o código"): os geradores em
`tools/contract/` montam pedidos de verdade junto com os fatos que eles têm por construção, este programa
diz o que o modelo decide, e o resultado vira o esperado dos casos que o gate e a integração JVM têm de
cumprir. Dois modos:

- `oracle validator <fatos.json>`: `validate` de `Validator.lean`, passo a passo, com o cache de replay;
- `oracle device <fatos.json>`: `verdict` sobre `deviceRequest` de `Suite/Gate.lean`;
- `oracle token-route <fatos.json>`: `tokenRouteVerdict`, as rotas que não exigem aparelho;
- `oracle gate-full <observações.json>`: `Suite.Full.decide`, a decisão inteira do gate sobre o que as peças
  dele disseram de cada pedido (`go/gate/full_model_test.go` grava as observações).

Os modos dos módulos ligados ao modelo (`sync`, `require-order`, `fence`, `client-cert`, `vpatch`, `guard`, `deceive`, `crl-number`, `adapter`, `audit-chain`) ficam em
`OracleBind/`.
-/

def reasonName : Reason → String
  | .missing => "MISSING" | .multiple => "MULTIPLE" | .malformed => "MALFORMED" | .typ => "TYP"
  | .alg => "ALG" | .jwk => "JWK" | .signature => "SIGNATURE" | .htm => "HTM" | .htu => "HTU"
  | .iat => "IAT" | .nonce => "NONCE" | .jti => "JTI" | .ath => "ATH" | .jktMismatch => "JKT_MISMATCH"

def optStr (j : Json) (k : String) : Option String :=
  match j.getObjValAs? String k with
  | .ok s => some s
  | .error _ => none

def parseProof (j : Json) : Except String (Option Proof) :=
  if j.isNull then pure none else do
    pure (some {
      typ := ← j.getObjValAs? String "typ"
      alg := ← j.getObjValAs? String "alg"
      jwkOk := ← j.getObjValAs? Bool "jwkOk"
      jkt := ← j.getObjValAs? String "jkt"
      sigOk := ← j.getObjValAs? Bool "sigOk"
      htm := ← j.getObjValAs? String "htm"
      htu := ← j.getObjValAs? String "htu"
      iat := ← j.getObjValAs? Int "iat"
      nonce := optStr j "nonce"
      jti := ← j.getObjValAs? String "jti"
      ath := optStr j "ath" })

def validatorCase (c : Json) : Except String Json := do
  let caseId ← c.getObjValAs? String "id"
  let cfg ← c.getObjVal? "config"
  let now ← cfg.getObjValAs? Int "now"
  let maxAge ← cfg.getObjValAs? Int "maxAge"
  let skew ← cfg.getObjValAs? Int "skew"
  let requireNonce ← cfg.getObjValAs? Bool "requireNonce"
  let nonces ← cfg.getObjValAs? (Array String) "nonces"
  let badJtis ← cfg.getObjValAs? (Array String) "malformedJtis"
  let steps ← c.getObjValAs? (Array Json) "steps"
  let mut seen : Seen := []
  let mut outs : Array Json := #[]
  for s in steps do
    let hs ← s.getObjValAs? (Array Json) "headers"
    let headers ← hs.toList.mapM parseProof
    let token := optStr s "accessToken"
    let tokenHash := (optStr s "tokenHash").getD ""
    let conf : Config := {
      now := now, maxAge := maxAge, skew := skew, requireNonce := requireNonce
      nonceOk := fun n => nonces.contains n
      hash := fun t => if some t = token then tokenHash else ""
      norm := fun u => u
      jtiOk := fun j => !badJtis.contains j }
    let r : Request := {
      headers := headers
      method := ← s.getObjValAs? String "method"
      htu := ← s.getObjValAs? String "htu"
      accessToken := token
      expectedJkt := optStr s "expectedJkt" }
    match validate conf seen r with
    | .ok (k, seen') =>
      seen := seen'
      outs := outs.push (Json.mkObj [("ok", true), ("jkt", k)])
    | .error e => outs := outs.push (Json.mkObj [("ok", false), ("reason", reasonName e)])
  pure (Json.mkObj [("id", caseId), ("outcomes", Json.arr outs)])

def modeOf : String → Except String Suite.Mode
  | "off" => pure .off | "monitor" => pure .monitor | "enforce" => pure .enforce
  | m => throw s!"modo desconhecido: {m}"

def keyOf : String → Except String Suite.KeyDevice
  | "unknown" => pure .unknown | "inactive" => pure .inactive
  | "activeOther" => pure .activeOther | "activeSame" => pure .activeSame
  | k => throw s!"chave desconhecida: {k}"

def verdictName : Suite.Verdict → String
  | .allow => "allow" | .deny => "deny" | .unavailable => "unavailable"

def deviceCase (c : Json) : Except String Json := do
  let id ← c.getObjValAs? String "id"
  let m ← modeOf (← c.getObjValAs? String "mode")
  let f : Suite.DeviceFacts := {
    tokenCnf := ← c.getObjValAs? Bool "tokenCnf"
    hasProof := ← c.getObjValAs? Bool "hasProof"
    key := ← keyOf (← c.getObjValAs? String "key")
    subjectKnown := ← c.getObjValAs? Bool "subjectKnown"
    subjectHasDevice := ← c.getObjValAs? Bool "subjectHasDevice"
    registryUp := ← c.getObjValAs? Bool "registryUp" }
  let other ← c.getObjValAs? Bool "otherChecksOk"
  let v := Suite.verdict m (Suite.deviceRequest f other) (Suite.deviceBoundUnknown f) f.tokenCnf
  pure (Json.mkObj [("id", id), ("verdict", verdictName v)])

def tokenRouteCase (c : Json) : Except String Json := do
  let id ← c.getObjValAs? String "id"
  let m ← modeOf (← c.getObjValAs? String "mode")
  let f : Suite.TokenRouteProofFacts := {
    tokenCnf := ← c.getObjValAs? Bool "tokenCnf"
    subjectKnown := ← c.getObjValAs? Bool "subjectKnown"
    subjectHasDevice := ← c.getObjValAs? Bool "subjectHasDevice"
    registryUp := ← c.getObjValAs? Bool "registryUp"
    hasProof := ← c.getObjValAs? Bool "hasProof" }
  let ok ← c.getObjValAs? Bool "checksOk"
  let v := Suite.tokenRouteVerdict m f ok
  pure (Json.mkObj [("id", id), ("verdict", verdictName v)])

def requireOf : String → Except String Suite.Full.Require
  | "dpop" => pure .dpop | "dpop+device" => pure .dpopDevice | "dpop+device+mtls" => pure .dpopDeviceMtls
  | "dbsc" => pure .dbsc | "dbsc-or-dpop" => pure .dbscOrDpop | "reonboard" => pure .reonboard
  | s => throw s!"exigência desconhecida: {s}"

def headerOf : String → Except String Suite.Full.Header
  | "absent" => pure .absent | "single" => pure .single | "other" => pure .other | "invalid" => pure .invalid
  | s => throw s!"estado de cabeçalho desconhecido: {s}"

def moduleOf (j? : Except String Json) : Except String Suite.Full.ModuleObs :=
  match j? with
  | .error _ => pure { boundErr := false, bound := false, evalErr := false, ok := false, reason := "", challenge := false }
  | .ok j => do
    pure {
      boundErr := ← j.getObjValAs? Bool "boundErr"
      bound := ← j.getObjValAs? Bool "bound"
      evalErr := ← j.getObjValAs? Bool "evalErr"
      ok := ← j.getObjValAs? Bool "ok"
      reason := ← j.getObjValAs? String "reason"
      challenge := ← j.getObjValAs? Bool "challenge" }

def kindName : Suite.Full.Kind → String
  | .allow => "allow" | .monitorAllow => "monitor-allow" | .deny => "deny" | .unavailable => "unavailable"
  | .challenge => "challenge" | .browser => "browser"

def gateFullCase (c : Json) : Except String Json := do
  let id ← c.getObjValAs? String "id"
  let f ← c.getObjVal? "obs"
  -- campo ausente vale o padrão de `obsDefaults` (go/gate/full_model_test.go); campo presente de tipo errado é erro
  let b (k : String) (d : Bool := false) : Except String Bool :=
    match f.getObjVal? k with | .error _ => pure d | .ok v => fromJson? v
  let s (k : String) (d : String := "") : Except String String :=
    match f.getObjVal? k with | .error _ => pure d | .ok v => fromJson? v
  let l (k : String) : Except String (List String) :=
    match f.getObjVal? k with | .error _ => pure [] | .ok v => (fun (a : Array String) => a.toList) <$> fromJson? v
  let o : Suite.Full.Obs := {
    require := ← requireOf (← s "require" "dpop")
    mode := ← modeOf (← s "mode" "enforce")
    stale := ← b "stale"
    stepUp := ← b "stepUp"
    pathOk := ← b "pathOk" true
    overrideAmbiguous := ← b "overrideAmbiguous"
    overrideOtherRoute := ← b "overrideOtherRoute"
    proofHeader := ← headerOf (← s "proofHeader" "absent")
    proofHeaderReason := ← s "proofHeaderReason"
    authState := ← headerOf (← s "authState" "absent")
    authReason := ← s "authReason"
    legacyBrowser := ← b "legacyBrowser"
    identitySpelling := ← b "identitySpelling"
    strayReason := ← s "strayReason"
    charsetBlock := ← b "charsetBlock"
    bodyUnknown := ← b "bodyUnknown"
    postOverrideRisk := ← b "postOverrideRisk"
    bodyCarry := ← b "bodyCarry"
    schemeScanFound := ← b "schemeScanFound"
    dbscInstalled := ← b "dbscInstalled"
    dbscInputReason := ← s "dbscInputReason"
    tokenFailure0 := ← s "tokenFailure0"
    schemeDpop := ← b "schemeDpop"
    unverifiedCnf := ← b "unverifiedCnf"
    cnfAmbiguous := ← b "cnfAmbiguous"
    proofCheck := ← s "proofCheck"
    tokenVerify := ← s "tokenVerify" "none"
    claimsCnf := ← b "claimsCnf"
    acrOk := ← b "acrOk" true
    subVerified := optStr f "subVerified"
    subText := ← s "subText"
    unverifiedSub := ← s "unverifiedSub"
    certFailure := ← s "certFailure"
    x5t := ← b "x5t"
    bindVP := ← s "bindVP"
    bindV := ← s "bindV"
    bindUP := ← s "bindUP"
    bindU := ← s "bindU"
    registryUp := ← b "registryUp" true
    proofDevFound := ← b "proofDevFound"
    proofDevActive := ← b "proofDevActive"
    proofDevSubject := ← s "proofDevSubject"
    checkDevice := ← s "checkDevice"
    uProofKey := ← s "uProofKey" "none"
    straySubs := ← l "straySubs"
    strayOk := ← l "strayOk"
    strayTokens := ← (match f.getObjVal? "strayTokens" with | .error _ => pure 0 | .ok v => fromJson? v)
    unverifiedSigRejected := ← b "unverifiedSigRejected"
    withDevice := ← l "withDevice"
    dbsc := ← moduleOf (f.getObjVal? "dbsc")
    stepUpMod := ← moduleOf (f.getObjVal? "stepUpMod")
    replay := ← s "replay" "fresh" }
  let out := Suite.Full.decide o
  pure (Json.mkObj [("id", id), ("kind", kindName out.kind), ("reason", out.reason), ("asksReplay", Suite.Full.replayAsked o)])

def main (args : List String) : IO UInt32 := do
  match args with
  | [kind, path] =>
    let text ← IO.FS.readFile path
    let res : Except String (Array Json) := do
      let root ← Json.parse text
      let cases ← root.getObjValAs? (Array Json) "cases"
      match kind with
      | "validator" => cases.mapM validatorCase
      | "device" => cases.mapM deviceCase
      | "token-route" => cases.mapM tokenRouteCase
      | "gate-full" => cases.mapM gateFullCase
      | "sync" => OracleBind.each cases OracleBind.Sync.run
      | "require-order" => OracleBind.each cases OracleBind.RequireOrder.run
      | "fence" => OracleBind.each cases OracleBind.Fence.run
      | "client-cert" => OracleBind.each cases OracleBind.EdgeCert.run
      | "vpatch" => OracleBind.each cases OracleBind.Vpatch.run
      | "guard" => OracleBind.each cases OracleBind.Guard.run
      | "app-session" => OracleBind.each cases OracleBind.AppSession.run
      | "deceive" => OracleBind.each cases OracleBind.Deceive.run
      | "crl-number" => OracleBind.each cases OracleBind.CrlNumber.run
      | "adapter" => OracleBind.each cases OracleBind.Adapter.run
      | "audit-chain" => OracleBind.each cases OracleBind.AuditChain.run
      | k => throw s!"tipo desconhecido: {k}"
    match res with
    | .ok outs =>
      for o in outs do IO.println o.compress
      pure 0
    | .error e => IO.eprintln s!"falha: {e}"; pure 1
  | _ => IO.eprintln "uso: oracle validator|device|token-route|gate-full|sync|... <fatos.json>"; pure 2
