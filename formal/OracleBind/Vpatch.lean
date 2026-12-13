-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle vpatch`: `Suite.EdgeCert.Waf.loadable` sobre `spec/contract/vpatch-observations.json`
(`go/waf/vpatch/formal_model_test.go`). As regras viram uma só regra `deny` quando `CheckRules` aceitou e uma
`allow` quando recusou; `hits` não importa para a admissão. `sameContent` diz se o último aceito tem o mesmo payload. Os instantes chegam deslocados para caber em `Nat`. -/
namespace OracleBind.Vpatch
open Suite.EdgeCert.Waf

def run (id : String) (o : Json) : Except String Json := do
  let rule : Rule Unit := { action := if (← bool o "rulesOk") then .deny else .allow, hits := fun _ => false }
  let p : Pkg Unit := { serial := ← nat o "serial", issuedAt := ← nat o "issuedAt", expiresAt := ← nat o "expiresAt",
                        rules := [rule], mode := .enforce, sigOk := ← bool o "sigOk", digest := 1 }
  -- o digest do último aceito: o do pacote (1) quando o conteúdo é o mesmo, outro (2) quando não
  let lastDigest := if (← bool o "sameContent") then 1 else 2
  let ok := loadable (← nat o "lastSerial") lastDigest (← nat o "now") p
  pure (out id (if ok then "accept" else "refuse") "")

end OracleBind.Vpatch
