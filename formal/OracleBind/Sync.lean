-- Copyright 2026 Under Protection
-- SPDX-License-Identifier: AGPL-3.0-only
import PossessioFormal
import OracleBind.Common
open Lean PossessioFormal

/-! `oracle sync`: `Suite.Sync.decideReason` sobre `spec/contract/control-plane-sync-observations.json`
(`go/cpsync/formal_model_test.go`). O digest vira 0 no estado e 0 ou 1 no bundle, conforme seja o mesmo. -/
namespace OracleBind.Sync
open Suite.Sync

def kindName : Kind → String | .apply => "apply" | .unchanged => "unchanged" | .refuse => "refuse"

def run (id : String) (o : Json) : Except String Json := do
  let pre ← str o "pre"
  let st : State := { version := ← nat o "stVersion", digest := 0, paranoia := ← bool o "stParanoia" }
  let b : Bundle := {
    version := ← nat o "version", digest := if (← bool o "sameDigest") then 0 else 1
    wellFormed := pre == "", controlOk := pre == "", localOk := ← bool o "local"
    antiDowngrade := ← bool o "antiDowngrade", paranoia := ← bool o "paranoia"
    loosensPolicy := ← bool o "loosensPolicy", indeterminate := ← bool o "indeterminate" }
  let (k, r) := decideReason st b
  pure (out id (kindName k) (if r == "pre" then pre else r))

end OracleBind.Sync
